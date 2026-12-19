//! PersistentVolume binder (upstream `pkg/controller/volume/persistentvolume`
//! `pv_controller.go`, v1.37).
//!
//! * **Claims** ([`PvKey::Claim`]): an unbound claim (no `bind-completed`)
//!   binds to the smallest sufficient `Available` volume of its class
//!   ([`find_best_match_for_claim`]) or to the volume it names; with no
//!   match a `WaitForFirstConsumer` claim waits for the scheduler's
//!   `volume.kubernetes.io/selected-node`, and a claim whose class names a
//!   provisioner is handed to it (`volume.kubernetes.io/storage-provisioner`
//!   plus the beta annotation). A bound claim whose volume vanished or is bound
//!   elsewhere becomes `Lost`.
//! * **Volumes** ([`PvKey::Volume`]): unclaimed → `Available`; claimed by a
//!   live claim (same UID — a recreated claim with the same name never
//!   inherits the volume) → `Bound`; claim gone → `Released` + reclaim
//!   (`Retain`: keep; `Delete`: left to the external provisioner when
//!   `pv.kubernetes.io/provisioned-by` is set, else `Failed`; `Recycle`:
//!   NFS volumes run an upstream recycler pod and unbind to `Available` on
//!   success, other plugins transition to `Failed`); bound by the controller to a claim that
//!   bound elsewhere → unbound.
//! * **Binding** ([`PersistentVolumeController::bind`]) writes the PV
//!   `claimRef` (+ `bound-by-controller`) first, then the PV phase, the PVC
//!   `volumeName` (+ `bind-completed`, `bound-by-controller`) and the PVC
//!   status — every update `resourceVersion`-preconditioned, so concurrent
//!   workers racing for one volume lose with `Conflict` and retry.
//! * [`PvKey::PendingClaims`] retries every unbound claim when a volume
//!   becomes available or a class changes (upstream's periodic resync).
//! * A claim naming a StorageClass the cache does not hold is resolved with
//!   a live quorum `GET` of the class before any static match: a class that
//!   exists (the informer lags) is used with its real binding mode, so a
//!   `WaitForFirstConsumer` class seen late never binds immediately; a class
//!   that does not exist at all binds `Immediate`, exactly like upstream
//!   `IsDelayBindingMode` (`NotFound` → not delayed), which static PVs with a
//!   class name but no StorageClass object (`manual`, the e2e storage suite's
//!   per-namespace class) rely on. A class with an unrecognised
//!   `volumeBindingMode` is never matched statically.
//! * A volume is released only after its claim is proven gone: a cache
//!   miss or a cached claim with another UID is confirmed with a live
//!   quorum `GET` first.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::{PersistentVolume, PersistentVolumeClaim};
use rk_api_storage::StorageClass;
use rk_client_api::{GetOptions, NamespaceScope, RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    RuntimeInstant, WriteSink,
};
use rk_informer::{IndexDef, InformerEvent, Lister, ObjectKey, SharedIndexInformer};
use rk_volume_binding::{
    ANN_BETA_STORAGE_PROVISIONER, ANN_BIND_COMPLETED, ANN_BOUND_BY_CONTROLLER,
    ANN_DYNAMICALLY_PROVISIONED, ANN_PRE_RESIZE_CAPACITY, ANN_SELECTED_NODE,
    ANN_STORAGE_PROVISIONER, BINDING_IMMEDIATE, BINDING_WAIT_FOR_FIRST_CONSUMER, CLAIM_BOUND,
    CLAIM_LOST, CLAIM_PENDING, NOT_SUPPORTED_PROVISIONER, RECLAIM_DELETE, RECLAIM_RECYCLE,
    VOLUME_AVAILABLE, VOLUME_BOUND, VOLUME_FAILED, VOLUME_RELEASED, access_modes_satisfied,
    annotation, attributes_class_matches, bind_claim_to_volume, bind_volume_to_claim, claim_class,
    claim_request_nanos, claim_wants_default_class, default_storage_class,
    find_best_match_for_claim, has_annotation, is_delay_binding_mode, is_volume_bound_to_claim,
    pv_capacity_nanos, pv_class, remove_annotation, set_annotation, volume_mode_mismatch,
};

use super::pv_recycler::{
    RecycleStep, delete_recycler_pod, recycler_pod_name, recycler_pod_pv_name, step_nfs_recycle,
};
use super::{ClassObj, PodObj, PvObj, PvcObj};
use crate::resource::Kube;
use crate::util::{ControllerContext, client_err};

/// Secondary index mapping `storageClassName` -> unbound `Available` non-deleting PVs.
const PV_AVAILABLE_CLASS_INDEX: &str = "rk-pv-available-class";
/// Secondary index mapping `namespace/name` -> non-deleting PVs pre-bound to that claim.
const PV_PREBOUND_CLAIM_INDEX: &str = "rk-pv-prebound-claim";

/// Outcome of [`PersistentVolumeController::bind`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BindOutcome {
    Bound,
    Skipped,
}

/// Snapshot index of unbound/available PVs grouped by `storageClassName` and
/// pre-bound PVs grouped by `(claim_namespace, claim_name)` used by
/// [`PersistentVolumeController::sync_pending_claims`] to avoid
/// `O(N_unbound_pvcs * N_pvs)` scans.
type PvByClassMap = HashMap<String, Vec<Arc<PvObj>>>;
type PvByClaimMap = HashMap<(String, String), Vec<Arc<PvObj>>>;

struct PendingPvIndex {
    available_by_class: PvByClassMap,
    prebound_by_claim: PvByClaimMap,
    pvs_gen: u64,
    default_class: Option<Arc<ClassObj>>,
    classes_gen: u64,
    bound_pvs: HashSet<String>,
}

impl PendingPvIndex {
    fn index_pvs(pvs: &[Arc<PvObj>]) -> (PvByClassMap, PvByClaimMap) {
        let mut available_by_class: PvByClassMap = HashMap::new();
        let mut prebound_by_claim: PvByClaimMap = HashMap::new();
        for pv in pvs {
            if pv.metadata.deletion_timestamp.is_some() {
                continue;
            }
            if let Some(ref r) = pv.spec.claim_ref {
                prebound_by_claim
                    .entry((r.namespace.clone(), r.name.clone()))
                    .or_default()
                    .push(Arc::clone(pv));
            } else if pv.status.phase == VOLUME_AVAILABLE {
                available_by_class
                    .entry(pv_class(pv).to_owned())
                    .or_default()
                    .push(Arc::clone(pv));
            }
        }
        (available_by_class, prebound_by_claim)
    }

    fn build(
        pvs: &[Arc<PvObj>],
        pvs_gen: u64,
        classes: &[Arc<ClassObj>],
        classes_gen: u64,
    ) -> Self {
        let (available_by_class, prebound_by_claim) = Self::index_pvs(pvs);
        let default_class = default_storage_class(classes.iter().map(|c| &c.0))
            .map(|sc| sc.metadata.name.as_str())
            .and_then(|name| classes.iter().find(|c| c.metadata.name == name))
            .cloned();
        Self {
            available_by_class,
            prebound_by_claim,
            pvs_gen,
            default_class,
            classes_gen,
            bound_pvs: HashSet::new(),
        }
    }

    fn refresh(&mut self, pvs: &Lister<PvObj>, classes: &Lister<ClassObj>) {
        let pv_snap = pvs.snapshot();
        let cur_pvs_gen = pv_snap.generation();
        if cur_pvs_gen != self.pvs_gen {
            let all_pvs = pv_snap.list_all();
            let (available_by_class, prebound_by_claim) = Self::index_pvs(&all_pvs);
            self.available_by_class = available_by_class;
            self.prebound_by_claim = prebound_by_claim;
            self.pvs_gen = cur_pvs_gen;
        }
        let snap = classes.snapshot();
        let cur_gen = snap.generation();
        if cur_gen != self.classes_gen {
            let all_classes = snap.list_all();
            self.default_class = default_storage_class(all_classes.iter().map(|c| &c.0))
                .map(|sc| sc.metadata.name.as_str())
                .and_then(|name| all_classes.iter().find(|c| c.metadata.name == name))
                .cloned();
            self.classes_gen = cur_gen;
        }
    }

    fn candidates_for<'a>(&'a self, pvc: &PersistentVolumeClaim) -> Vec<&'a PersistentVolume> {
        let class = claim_class(pvc);
        let prebound = self
            .prebound_by_claim
            .get(&(pvc.metadata.namespace.clone(), pvc.metadata.name.clone()));
        let avail = self.available_by_class.get(class);
        let cap = prebound.map_or(0, Vec::len) + avail.map_or(0, Vec::len);
        let mut out = Vec::with_capacity(cap);
        if let Some(list) = prebound {
            for pv in list {
                if !self.bound_pvs.contains(&pv.metadata.name) {
                    out.push(&pv.0);
                }
            }
        }
        if let Some(list) = avail {
            for pv in list {
                if !self.bound_pvs.contains(&pv.metadata.name) {
                    out.push(&pv.0);
                }
            }
        }
        out
    }
}

/// Requeue period of an unbound `Immediate` claim with nothing to bind to
/// (upstream `--pvclaimbinder-sync-period`).
pub const PENDING_CLAIM_RESYNC: Duration = Duration::from_secs(15);

/// Work item of the [`PersistentVolumeController`].
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum PvKey {
    /// A claim (`namespace/name`).
    Claim(ObjectKey),
    /// A volume (by name).
    Volume(Arc<str>),
    /// Retry every unbound claim.
    PendingClaims,
}

/// The PV / PVC binder.
pub struct PersistentVolumeController<C, S> {
    ctx: ControllerContext<C, S>,
    pvs: Lister<PvObj>,
    pvcs: Lister<PvcObj>,
    classes: Lister<ClassObj>,
    /// claim key (`namespace/name`) -> (provisioner, start instant) for
    /// `volume_operation_total_seconds{operation_name="provision"}`.
    provisioning_started: Mutex<HashMap<String, (String, RuntimeInstant)>>,
}

impl<C, S> core::fmt::Debug for PersistentVolumeController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PersistentVolumeController")
            .finish_non_exhaustive()
    }
}

/// Whether `pv`'s labels satisfy `pvc.spec.selector` (always `true` when the
/// claim carries no selector; an invalid selector matches nothing).
fn claim_selector_matches(pvc: &PersistentVolumeClaim, pv: &PersistentVolume) -> bool {
    let Some(sel) = pvc.spec.selector.as_deref() else {
        return true;
    };
    let empty = std::collections::BTreeMap::new();
    let labels = pv.metadata.labels.as_ref().unwrap_or(&empty);
    sel.matches(labels).unwrap_or(false)
}

/// `checkVolumeSatisfyClaim`: capacity, class, access modes, volume mode,
/// `VolumeAttributesClass`, and label selector.
fn volume_satisfies_claim(pv: &PersistentVolume, pvc: &PersistentVolumeClaim) -> bool {
    pv_capacity_nanos(pv) >= claim_request_nanos(pvc)
        && pv_class(pv) == claim_class(pvc)
        && access_modes_satisfied(pvc, pv)
        && !volume_mode_mismatch(pvc, pv)
        && attributes_class_matches(pvc, pv)
        && claim_selector_matches(pvc, pv)
}

/// Binding mode of a claim's class as far as the caches know it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClassMode {
    /// Empty class name, a class with `Immediate` (or unset), or a class
    /// name with no StorageClass object (confirmed by a live `GET`).
    Immediate,
    /// A cached `WaitForFirstConsumer` class.
    Delay,
    /// An unrecognised binding mode: defer.
    Unknown,
}

fn mode_of(class: &StorageClass) -> ClassMode {
    match class.volume_binding_mode.as_deref() {
        None => ClassMode::Immediate,
        Some(m) if m == BINDING_IMMEDIATE => ClassMode::Immediate,
        Some(m) if m == BINDING_WAIT_FOR_FIRST_CONSUMER => ClassMode::Delay,
        Some(_) => ClassMode::Unknown,
    }
}

/// `true` when the PV is a static CSI volume or was dynamically
/// provisioned: its `Delete` reclaim belongs to the external deleter.
fn external_deleter(pv: &PersistentVolume) -> bool {
    has_annotation(&pv.metadata, ANN_DYNAMICALLY_PROVISIONED)
        || pv.spec.persistent_volume_source.csi.is_some()
}

fn claim_keys(ev: &InformerEvent<PvcObj>) -> Vec<PvKey> {
    let pvc = ev.object();
    let mut keys = vec![PvKey::Claim(ObjectKey::namespaced(
        &pvc.metadata.namespace,
        &pvc.metadata.name,
    ))];
    if !pvc.spec.volume_name.is_empty() {
        keys.push(PvKey::Volume(Arc::from(pvc.spec.volume_name.as_str())));
    }
    keys
}

fn volume_keys(ev: &InformerEvent<PvObj>) -> Vec<PvKey> {
    let pv = ev.object();
    let mut keys = vec![PvKey::Volume(Arc::from(pv.metadata.name.as_str()))];
    match pv.spec.claim_ref.as_deref() {
        Some(r) if !r.name.is_empty() => {
            keys.push(PvKey::Claim(ObjectKey::namespaced(&r.namespace, &r.name)));
            if r.uid.is_empty() && !matches!(ev, InformerEvent::Deleted(_)) {
                keys.push(PvKey::PendingClaims);
            }
        }
        _ if !matches!(ev, InformerEvent::Deleted(_)) => keys.push(PvKey::PendingClaims),
        _ => {}
    }
    // A volume rebind (e.g. by the generic volume populator) steals the PV
    // from its previous claimant. Sync that claim too so it becomes `Lost`
    // without waiting for a periodic full resync.
    if let InformerEvent::Modified { old, .. } = ev {
        if let Some(r) = old.spec.claim_ref.as_deref().filter(|r| !r.name.is_empty()) {
            let key = PvKey::Claim(ObjectKey::namespaced(&r.namespace, &r.name));
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    keys
}

impl<C, S> PersistentVolumeController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the binder over shared PV / PVC / StorageClass caches.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        pvs: &SharedIndexInformer<PvObj>,
        pvcs: &SharedIndexInformer<PvcObj>,
        classes: &SharedIndexInformer<ClassObj>,
    ) -> Self {
        if let Ok(def) = IndexDef::new(PV_AVAILABLE_CLASS_INDEX, |pv: &PvObj, out| {
            if pv.metadata.deletion_timestamp.is_none()
                && pv.spec.claim_ref.is_none()
                && pv.status.phase == VOLUME_AVAILABLE
            {
                out.push(pv_class(pv).to_owned());
            }
        }) {
            drop(pvs.add_index(def));
        }
        if let Ok(def) = IndexDef::new(PV_PREBOUND_CLAIM_INDEX, |pv: &PvObj, out| {
            if pv.metadata.deletion_timestamp.is_none() {
                if let Some(ref r) = pv.spec.claim_ref {
                    out.push(format!("{}/{}", r.namespace, r.name));
                }
            }
        }) {
            drop(pvs.add_index(def));
        }
        Self {
            ctx,
            pvs: pvs.lister(),
            pvcs: pvcs.lister(),
            classes: classes.lister(),
            provisioning_started: Mutex::new(HashMap::new()),
        }
    }

    fn claim_metric_key(pvc: &PersistentVolumeClaim) -> String {
        format!("{}/{}", pvc.metadata.namespace, pvc.metadata.name)
    }

    fn record_provision_start(&self, pvc: &PersistentVolumeClaim, provisioner: &str) {
        let key = Self::claim_metric_key(pvc);
        self.provisioning_started
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key)
            .or_insert_with(|| (provisioner.to_owned(), self.ctx.clock.now_monotonic()));
    }

    fn record_provision_complete(&self, pvc: &PersistentVolumeClaim) {
        let key = Self::claim_metric_key(pvc);
        let started = self
            .provisioning_started
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        if let Some((provisioner, start)) = started {
            let duration = self
                .ctx
                .clock
                .now_monotonic()
                .saturating_duration_since(start);
            super::observe_volume_operation(&provisioner, "provision", duration);
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        pvs: &SharedIndexInformer<PvObj>,
        pvcs: &SharedIndexInformer<PvcObj>,
        classes: &SharedIndexInformer<ClassObj>,
    ) -> Result<Controller<PvKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_many(pvcs, claim_keys);
        ctrl.watch_informer_many(pvs, volume_keys);
        ctrl.watch_informer(classes, |_ev: &InformerEvent<ClassObj>| {
            Some(PvKey::PendingClaims)
        });
        Ok(ctrl)
    }

    /// Subscribes `ctrl` to `default/recycler-for-*` pod updates so NFS
    /// recycler pod completion wakes its PV reconcile immediately.
    pub fn watch_recycler_pods(ctrl: &Controller<PvKey, Self>, pods: &SharedIndexInformer<PodObj>) {
        ctrl.watch_informer(pods, |ev: &InformerEvent<PodObj>| {
            recycler_pod_pv_name(&ev.object().0).map(|pv| PvKey::Volume(Arc::from(pv)))
        });
    }

    /// The claim's class and its binding mode. When
    /// `spec.storageClassName` is `None` (omitted, and no beta annotation),
    /// resolves to the effective default `StorageClass` (upstream
    /// `pkg/volume/util/storageclass.go` `GetDefaultClass`: newest
    /// `creationTimestamp`, ties broken by smallest name); an explicit
    /// `Some("")` opts out and resolves to no class. A named class the
    /// cache misses is read live ([`Self::live_class`]).
    ///
    /// # Errors
    /// The live `GET` failed with anything but `NotFound`.
    async fn class_of_with_default(
        &self,
        pvc: &PersistentVolumeClaim,
        cached_default: Option<&Option<Arc<ClassObj>>>,
    ) -> Result<(Option<Arc<ClassObj>>, ClassMode), ControllerError> {
        if claim_wants_default_class(pvc) {
            let best = if let Some(default) = cached_default {
                default.clone()
            } else {
                let classes = self.classes.list_all();
                let best_name = default_storage_class(classes.iter().map(|c| &c.0))
                    .map(|sc| sc.metadata.name.as_str());
                best_name
                    .and_then(|name| classes.iter().find(|c| c.metadata.name == name))
                    .cloned()
            };
            return Ok(match best {
                Some(c) => {
                    let mode = mode_of(&c);
                    (Some(c), mode)
                }
                None => (None, ClassMode::Immediate),
            });
        }
        let name = claim_class(pvc);
        if name.is_empty() {
            return Ok((None, ClassMode::Immediate));
        }
        let class = match self.classes.get_cluster(name) {
            Some(c) => Some(c),
            None => self.live_class(name).await?.map(Arc::new),
        };
        Ok(match class {
            Some(c) => {
                let mode = mode_of(&c);
                (Some(c), mode)
            }
            // Upstream `IsDelayBindingMode`: a class that does not exist is
            // not a delayed-binding class.
            None => (None, ClassMode::Immediate),
        })
    }

    /// Live quorum `GET` of a StorageClass the cache misses (`None`: it does
    /// not exist).
    async fn live_class(&self, name: &str) -> Result<Option<ClassObj>, ControllerError> {
        match self
            .ctx
            .client
            .get_typed::<ClassObj>(
                &self.ctx.request,
                NamespaceScope::Cluster,
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(c) => Ok(Some(c)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(client_err(e)),
        }
    }

    fn candidate_pvs_indexed(&self, pvc: &PersistentVolumeClaim) -> Vec<Arc<PvObj>> {
        let class = claim_class(pvc);
        let claim_key = format!("{}/{}", pvc.metadata.namespace, pvc.metadata.name);
        // Query both indexes against a single snapshot so a concurrent prebind
        // transition cannot hide a PV between the two lookups.
        let snap = self.pvs.snapshot();
        match (
            snap.by_index(PV_PREBOUND_CLAIM_INDEX, &claim_key),
            snap.by_index(PV_AVAILABLE_CLASS_INDEX, class),
        ) {
            (Ok(mut prebound), Ok(avail)) => {
                prebound.extend(avail);
                prebound
            }
            _ => snap.list_all(),
        }
    }

    async fn sync(&self, key: &PvKey) -> Result<ReconcileAction, ControllerError> {
        match key {
            PvKey::Claim(k) => {
                let Some(pvc) = self.pvcs.get(k.namespace(), k.name()) else {
                    return Ok(ReconcileAction::Done);
                };
                if has_annotation(&pvc.metadata, ANN_BIND_COMPLETED) {
                    Box::pin(self.sync_bound_claim(&pvc)).await
                } else {
                    Box::pin(self.sync_unbound_claim(&pvc, None)).await
                }
            }
            PvKey::Volume(name) => Box::pin(self.sync_volume(name)).await,
            PvKey::PendingClaims => Box::pin(self.sync_pending_claims()).await,
        }
    }

    async fn sync_pending_claims(&self) -> Result<ReconcileAction, ControllerError> {
        let pvcs: Vec<Arc<PvcObj>> = self
            .pvcs
            .list_all()
            .into_iter()
            .filter(|pvc| {
                !has_annotation(&pvc.metadata, ANN_BIND_COMPLETED)
                    && pvc.metadata.deletion_timestamp.is_none()
            })
            .collect();
        if pvcs.is_empty() {
            return Ok(ReconcileAction::Done);
        }
        let pv_snap = self.pvs.snapshot();
        let all_pvs = pv_snap.list_all();
        let class_snap = self.classes.snapshot();
        let all_classes = class_snap.list_all();
        let mut index = PendingPvIndex::build(
            &all_pvs,
            pv_snap.generation(),
            &all_classes,
            class_snap.generation(),
        );
        let mut first_err = None;
        for pvc in pvcs {
            if let Err(e) = Box::pin(self.sync_unbound_claim(&pvc, Some(&mut index))).await {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(ReconcileAction::Done), Err)
    }

    /// `syncUnboundClaim` (upstream
    /// `pkg/controller/volume/persistentvolume/pv_controller.go`).
    async fn sync_unbound_claim(
        &self,
        pvc: &PersistentVolumeClaim,
        mut pending_index: Option<&mut PendingPvIndex>,
    ) -> Result<ReconcileAction, ControllerError> {
        if pvc.metadata.deletion_timestamp.is_some() {
            // Never retroactively assign a default StorageClass, bind an
            // Available PV, or hand off to a dynamic provisioner for an
            // unbound claim that is already terminating: binding a deleting
            // PVC to an Available PV with ReclaimPolicy=Delete would release
            // and reclaim (delete) that PV once the PVC's finalizers clear.
            return Ok(ReconcileAction::Done);
        }
        if let Some(index) = pending_index.as_deref_mut() {
            index.refresh(&self.pvs, &self.classes);
        }
        let cached_default = pending_index.as_deref().map(|i| &i.default_class);
        let (class, mode) = self.class_of_with_default(pvc, cached_default).await?;
        // RetroactiveDefaultStorageClass: persist the resolved effective
        // default StorageClass onto unbound claims created with omitted
        // `spec.storageClassName` (both unnamed and named `spec.volumeName`
        // claims) so matching, scheduling and provisioning all agree on the
        // class name, while explicit `Some("")` stays opted out.
        let assigned;
        let pvc = if claim_wants_default_class(pvc) {
            if let Some(sc) = class.as_deref() {
                let mut c = pvc.clone();
                c.spec.storage_class_name = Some(sc.metadata.name.clone());
                assigned = self
                    .ctx
                    .sink
                    .update_typed(&self.ctx.request, &Kube::new(c), &UpdateOptions::default())
                    .await?
                    .0;
                &assigned
            } else {
                pvc
            }
        } else {
            pvc
        };
        if pvc.spec.volume_name.is_empty() {
            if mode == ClassMode::Unknown {
                // The class's mode is not one this binder knows: binding
                // now could bind a delayed-binding claim immediately.
                // A class event re-syncs every pending claim.
                self.set_claim_phase(pvc, CLAIM_PENDING).await?;
                return Ok(ReconcileAction::RequeueAfter(PENDING_CLAIM_RESYNC));
            }
            let delay = mode == ClassMode::Delay;
            debug_assert_eq!(delay, is_delay_binding_mode(class.as_deref().map(|c| &c.0)));
            if let Some(index) = pending_index {
                // Re-check PV informer generation after any awaited default-class
                // write so newly arrived pre-bound or available PVs are visible.
                index.refresh(&self.pvs, &self.classes);
                let matched = {
                    let refs = index.candidates_for(pvc);
                    find_best_match_for_claim(pvc, &refs, delay).cloned()
                };
                return match matched {
                    Some(pv) => {
                        let pv_name = pv.metadata.name.clone();
                        match self.bind(&pv, pvc).await? {
                            BindOutcome::Bound => {
                                index.bound_pvs.insert(pv_name);
                                Ok(ReconcileAction::Done)
                            }
                            BindOutcome::Skipped => Ok(ReconcileAction::Done),
                        }
                    }
                    None => {
                        self.no_match(pvc, class.as_deref().map(|c| &c.0), delay)
                            .await
                    }
                };
            }
            let pvs = self.candidate_pvs_indexed(pvc);
            let refs: Vec<&PersistentVolume> = pvs.iter().map(|p| &p.0).collect();
            return match find_best_match_for_claim(pvc, &refs, delay) {
                Some(pv) => self.bind(pv, pvc).await.map(|_| ReconcileAction::Done),
                None => {
                    self.no_match(pvc, class.as_deref().map(|c| &c.0), delay)
                        .await
                }
            };
        }
        // The user (or a provisioner) named the volume.
        let Some(pv) = self.pvs.get_cluster(&pvc.spec.volume_name) else {
            self.set_claim_phase(pvc, CLAIM_PENDING).await?;
            return Ok(ReconcileAction::Done);
        };
        let bindable = claim_selector_matches(pvc, &pv)
            && match pv.spec.claim_ref.as_deref() {
                None => volume_satisfies_claim(&pv, pvc),
                Some(_) => is_volume_bound_to_claim(&pv, pvc),
            };
        if bindable {
            self.bind(&pv, pvc).await.map(|_| ReconcileAction::Done)
        } else {
            // Mismatching volume, or bound to another claim: wait.
            self.set_claim_phase(pvc, CLAIM_PENDING).await?;
            Ok(ReconcileAction::Done)
        }
    }

    /// No volume matched: wait for the scheduler, hand off to a
    /// provisioner, or keep retrying.
    async fn no_match(
        &self,
        pvc: &PersistentVolumeClaim,
        class: Option<&StorageClass>,
        delay: bool,
    ) -> Result<ReconcileAction, ControllerError> {
        if delay && !has_annotation(&pvc.metadata, ANN_SELECTED_NODE) {
            // `WaitForFirstConsumer`: the scheduler picks the node first.
            self.set_claim_phase(pvc, CLAIM_PENDING).await?;
            return Ok(ReconcileAction::Done);
        }
        let provisioner = class
            .map(|c| c.provisioner.as_str())
            .filter(|p| !p.is_empty() && *p != NOT_SUPPORTED_PROVISIONER);
        let Some(provisioner) = provisioner else {
            self.set_claim_phase(pvc, CLAIM_PENDING).await?;
            return Ok(ReconcileAction::RequeueAfter(PENDING_CLAIM_RESYNC));
        };
        // `provisionClaim` → external provisioner hand-off.
        self.record_provision_start(pvc, provisioner);
        let current = annotation(&pvc.metadata, ANN_STORAGE_PROVISIONER);
        let pvc = if current == Some(provisioner)
            && annotation(&pvc.metadata, ANN_BETA_STORAGE_PROVISIONER) == Some(provisioner)
        {
            pvc.clone()
        } else {
            let mut c = pvc.clone();
            set_annotation(&mut c.metadata, ANN_STORAGE_PROVISIONER, provisioner);
            set_annotation(&mut c.metadata, ANN_BETA_STORAGE_PROVISIONER, provisioner);
            self.ctx
                .sink
                .update_typed(&self.ctx.request, &Kube::new(c), &UpdateOptions::default())
                .await?
                .0
        };
        self.set_claim_phase(&pvc, CLAIM_PENDING).await?;
        Ok(ReconcileAction::Done)
    }

    /// `syncBoundClaim` (upstream
    /// `pkg/controller/volume/persistentvolume/pv_controller.go`).
    async fn sync_bound_claim(
        &self,
        pvc: &PersistentVolumeClaim,
    ) -> Result<ReconcileAction, ControllerError> {
        // A claim already bound when this controller first sees it (for
        // example one completed by a provisioner or a previous process) still
        // closes its provisioning timer.
        self.record_provision_complete(pvc);
        if pvc.spec.volume_name.is_empty() {
            self.set_claim_phase(pvc, CLAIM_LOST).await?;
            return Ok(ReconcileAction::Done);
        }
        let Some(pv) = self.pvs.get_cluster(&pvc.spec.volume_name) else {
            // Bound claim has lost its PersistentVolume. Data on the volume is lost!
            self.set_claim_phase(pvc, CLAIM_LOST).await?;
            return Ok(ReconcileAction::Done);
        };
        match pv.spec.claim_ref.as_deref() {
            // Volume unbound (e.g. restored from backup): repair only for a
            // live claim — never re-bind an unclaimed PV to a terminating PVC,
            // because clearing the PVC's finalizers would then cause
            // `syncVolume` to release and reclaim (Delete) the PV.
            None if pvc.metadata.deletion_timestamp.is_some() => Ok(ReconcileAction::Done),
            None => self.bind(&pv, pvc).await.map(|_| ReconcileAction::Done),
            Some(r) if !r.uid.is_empty() && r.uid == pvc.metadata.uid => {
                self.bind(&pv, pvc).await.map(|_| ReconcileAction::Done)
            }
            // Two claims are bound to the same volume; this one incorrectly.
            Some(_) => {
                self.set_claim_phase(pvc, CLAIM_LOST).await?;
                Ok(ReconcileAction::Done)
            }
        }
    }

    /// Live quorum `GET` of a claim (bypasses the informer cache).
    async fn live_claim(
        &self,
        ns: &str,
        name: &str,
    ) -> Result<Option<PersistentVolumeClaim>, ControllerError> {
        match self
            .ctx
            .client
            .get_typed::<PvcObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(ns),
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(c) => Ok(Some(c.0)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(client_err(e)),
        }
    }

    /// `bind`: PV `claimRef`, PV phase, PVC `volumeName` + annotations, PVC
    /// status — each write only when dirty.
    ///
    /// Safety guarantee against stale-claim binding: whenever `pv.spec.claimRef`
    /// must be written (`dirty == true`), we re-verify the claim via a live
    /// quorum `GET` ([`Self::live_claim`]) immediately before the PV update and
    /// require that the claim still exists, carries the exact same
    /// `metadata.uid`, and has no `metadata.deletionTimestamp`. If the claim
    /// was deleted, started terminating, or was recreated under a new UID after
    /// matching, we abort before mutating the PV so an `Available`
    /// `Delete`-policy PV can never acquire a stale `claimRef` and be reclaimed
    /// by `syncVolume`. Because Kubernetes single-object `PUT` updates cannot
    /// span both the PV and PVC keys atomically, this quorum re-check closes
    /// the informer/sync lag window down to the single PV `PUT` round-trip
    /// while keeping the PV write `resourceVersion`-preconditioned.
    async fn bind(
        &self,
        pv: &PersistentVolume,
        pvc: &PersistentVolumeClaim,
    ) -> Result<BindOutcome, ControllerError> {
        let opts = UpdateOptions::default();
        let (mut new_pv, dirty) = bind_volume_to_claim(pv, pvc);
        if dirty {
            let Some(live_pvc) = self
                .live_claim(&pvc.metadata.namespace, &pvc.metadata.name)
                .await?
            else {
                return Ok(BindOutcome::Skipped);
            };
            if live_pvc.metadata.uid != pvc.metadata.uid
                || live_pvc.metadata.deletion_timestamp.is_some()
            {
                return Ok(BindOutcome::Skipped);
            }
            new_pv = self
                .ctx
                .sink
                .update_typed(&self.ctx.request, &Kube::new(new_pv), &opts)
                .await?
                .0;
        }
        let new_pv = self.set_volume_phase(&new_pv, VOLUME_BOUND, "", "").await?;
        let (mut new_pvc, dirty) = bind_claim_to_volume(pvc, &new_pv);
        if dirty {
            new_pvc = self
                .ctx
                .sink
                .update_typed(&self.ctx.request, &Kube::new(new_pvc), &opts)
                .await?
                .0;
        }
        self.set_claim_bound(&new_pvc, &new_pv).await?;
        self.record_provision_complete(pvc);
        Ok(BindOutcome::Bound)
    }

    /// The live claim `claimRef` points at: the cache when it holds the
    /// same UID, otherwise a quorum `GET` (a cache miss or a cached claim
    /// with another UID may just be a lagging informer); a claim with
    /// another UID is a different (recreated) claim.
    async fn referenced_claim(
        &self,
        ns: &str,
        name: &str,
        uid: &str,
    ) -> Result<Option<PersistentVolumeClaim>, ControllerError> {
        let found = match self.pvcs.get(ns, name).filter(|c| c.metadata.uid == uid) {
            Some(c) => Some(c.0.clone()),
            None => match self
                .ctx
                .client
                .get_typed::<PvcObj>(
                    &self.ctx.request,
                    NamespaceScope::namespaced(ns),
                    name,
                    &GetOptions::default(),
                )
                .await
            {
                Ok(c) => Some(c.0),
                Err(e) if e.is_not_found() => None,
                Err(e) => return Err(client_err(e)),
            },
        };
        Ok(found.filter(|c| c.metadata.uid == uid))
    }

    /// `syncVolume`.
    async fn sync_volume(&self, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(pv) = self.pvs.get_cluster(name) else {
            return Ok(ReconcileAction::Done);
        };
        let Some(cref) = pv.spec.claim_ref.as_deref().filter(|r| !r.uid.is_empty()) else {
            // Unused, or pre-bound by the user and waiting for its claim.
            self.set_volume_phase(&pv, VOLUME_AVAILABLE, "", "").await?;
            return Ok(ReconcileAction::Done);
        };
        let claim = self
            .referenced_claim(&cref.namespace, &cref.name, &cref.uid)
            .await?;
        let Some(pvc) = claim else {
            // Upstream `pv_controller.go:664-690`: once the referenced claim
            // is confirmed gone from cache and apiserver, always transition
            // the PV to `Released` keeping `claimRef` intact (never unbind a
            // restored `Pending` Retain PV back to `Available`).
            let pv = if pv.status.phase == VOLUME_RELEASED || pv.status.phase == VOLUME_FAILED {
                pv.0.clone()
            } else {
                self.set_volume_phase(&pv, VOLUME_RELEASED, "", "").await?
            };
            return self.reclaim(&pv).await;
        };
        if pvc.spec.volume_name.is_empty() {
            // Binding in progress: the claim sync completes it.
            return Ok(ReconcileAction::Done);
        }
        if pvc.spec.volume_name == pv.metadata.name {
            self.set_volume_phase(&pv, VOLUME_BOUND, "", "").await?;
            return Ok(ReconcileAction::Done);
        }
        // The claim bound to another volume.
        if has_annotation(&pv.metadata, ANN_DYNAMICALLY_PROVISIONED)
            && pv.spec.persistent_volume_reclaim_policy == RECLAIM_DELETE
        {
            // Provisioned for this claim but no longer needed.
            let pv = self.set_volume_phase(&pv, VOLUME_RELEASED, "", "").await?;
            return self.reclaim(&pv).await;
        }
        self.unbind_volume(&pv).await
    }

    /// `unbindVolume`: a controller binding is dropped entirely; a user
    /// pre-binding keeps the name and loses only the UID.
    async fn unbind_volume(
        &self,
        pv: &PersistentVolume,
    ) -> Result<ReconcileAction, ControllerError> {
        let mut c = pv.clone();
        if has_annotation(&c.metadata, ANN_BOUND_BY_CONTROLLER) {
            c.spec.claim_ref = None;
            remove_annotation(&mut c.metadata, ANN_BOUND_BY_CONTROLLER);
        } else if let Some(r) = c.spec.claim_ref.as_deref_mut() {
            r.uid.clear();
        }
        let c = self
            .ctx
            .sink
            .update_typed(&self.ctx.request, &Kube::new(c), &UpdateOptions::default())
            .await?;
        self.set_volume_phase(&c, VOLUME_AVAILABLE, "", "").await?;
        Ok(ReconcileAction::Done)
    }

    /// `reclaimVolume` for a `Released` volume.
    async fn reclaim(&self, pv: &PersistentVolume) -> Result<ReconcileAction, ControllerError> {
        if pv.status.phase == VOLUME_FAILED || pv.metadata.deletion_timestamp.is_some() {
            return Ok(ReconcileAction::Done);
        }
        match pv.spec.persistent_volume_reclaim_policy.as_str() {
            RECLAIM_RECYCLE => {
                if let Some(nfs) = pv.spec.persistent_volume_source.nfs.as_deref() {
                    return match step_nfs_recycle(&self.ctx, pv, nfs).await? {
                        RecycleStep::Succeeded => {
                            let res = self.unbind_volume(pv).await?;
                            let pod_name = recycler_pod_name(&pv.metadata.name);
                            delete_recycler_pod(&self.ctx, &pod_name).await?;
                            Ok(res)
                        }
                        RecycleStep::Requeue(delay) => Ok(ReconcileAction::RequeueAfter(delay)),
                        RecycleStep::Failed(msg) => {
                            self.set_volume_phase(pv, VOLUME_FAILED, "VolumeFailedRecycle", &msg)
                                .await?;
                            let pod_name = recycler_pod_name(&pv.metadata.name);
                            delete_recycler_pod(&self.ctx, &pod_name).await?;
                            Ok(ReconcileAction::Done)
                        }
                    };
                }
                self.set_volume_phase(
                    pv,
                    VOLUME_FAILED,
                    "VolumeFailedRecycle",
                    "No recycler plugin found for the volume!",
                )
                .await?;
            }
            // CSI / external provisioners delete their own volumes (a
            // static `spec.csi` volume stays `Released` for the external
            // deleter).
            RECLAIM_DELETE if !external_deleter(pv) => {
                let msg = format!(
                    "error getting deleter volume plugin for volume {:?}: no deletable volume plugin matched",
                    pv.metadata.name
                );
                self.set_volume_phase(pv, VOLUME_FAILED, "VolumeFailedDelete", &msg)
                    .await?;
            }
            // `Retain` (and the external-deleter `Delete`).
            _ => {}
        }
        Ok(ReconcileAction::Done)
    }

    /// `updateVolumePhase` (no write when unchanged).
    async fn set_volume_phase(
        &self,
        pv: &PersistentVolume,
        phase: &str,
        reason: &str,
        message: &str,
    ) -> Result<PersistentVolume, ControllerError> {
        let s = &pv.status;
        if s.phase == phase && s.reason == reason && s.message == message {
            return Ok(pv.clone());
        }
        let mut c = pv.clone();
        if c.status.phase != phase {
            c.status.last_phase_transition_time = Some(self.ctx.now());
        }
        phase.clone_into(&mut c.status.phase);
        reason.clone_into(&mut c.status.reason);
        message.clone_into(&mut c.status.message);
        Ok(self
            .ctx
            .sink
            .update_status(&self.ctx.request, &Kube::new(c), &UpdateOptions::default())
            .await?
            .0)
    }

    /// `updateClaimStatus` for a phase-only change.
    async fn set_claim_phase(
        &self,
        pvc: &PersistentVolumeClaim,
        phase: &str,
    ) -> Result<(), ControllerError> {
        if pvc.status.phase == phase {
            return Ok(());
        }
        let mut c = pvc.clone();
        phase.clone_into(&mut c.status.phase);
        self.ctx
            .sink
            .update_status(&self.ctx.request, &Kube::new(c), &UpdateOptions::default())
            .await?;
        Ok(())
    }

    /// `Bound` + the volume's access modes; `status.capacity` is
    /// initialised only on the transition to `Bound` (afterwards it belongs
    /// to volume expansion and is never reset to the PV size). On the
    /// Pending → Bound transition the statically-bound volume's
    /// `volumeAttributesClassName` becomes
    /// `status.currentVolumeAttributesClassName` (upstream
    /// `updateClaimStatus`; afterwards only the external resizer updates it).
    #[allow(clippy::print_stderr)] // Upstream logs a warning here; this controller has no logger.
    async fn set_claim_bound(
        &self,
        pvc: &PersistentVolumeClaim,
        pv: &PersistentVolume,
    ) -> Result<(), ControllerError> {
        let s = &pvc.status;
        let to_bound = s.phase != CLAIM_BOUND;
        let set_current_vac = s.phase == CLAIM_PENDING
            && to_bound
            && s.current_volume_attributes_class_name != pv.spec.volume_attributes_class_name;
        if !to_bound && s.access_modes == pv.spec.access_modes && !set_current_vac {
            return Ok(());
        }
        let mut c = pvc.clone();
        CLAIM_BOUND.clone_into(&mut c.status.phase);
        c.status.access_modes.clone_from(&pv.spec.access_modes);
        if to_bound {
            c.status.capacity.clone_from(&pv.spec.capacity);
            if let Some(pre) = annotation(&pv.metadata, ANN_PRE_RESIZE_CAPACITY) {
                match rk_api_meta::Quantity::parse(pre) {
                    Ok(pre_qty) => {
                        c.status
                            .capacity
                            .get_or_insert_with(std::collections::BTreeMap::new)
                            .insert("storage".to_owned(), pre_qty);
                    }
                    Err(e) => {
                        eprintln!(
                            "warning: parsing {ANN_PRE_RESIZE_CAPACITY} {:?} from persistentvolume {:?} failed: {e}; falling back to spec.capacity",
                            pre, pv.metadata.name
                        );
                    }
                }
            }
        }
        if set_current_vac {
            c.status
                .current_volume_attributes_class_name
                .clone_from(&pv.spec.volume_attributes_class_name);
        }
        self.ctx
            .sink
            .update_status(&self.ctx.request, &Kube::new(c), &UpdateOptions::default())
            .await?;
        Ok(())
    }
}

impl<C, S> Reconciler<PvKey> for PersistentVolumeController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: PvKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.sync(&key).await
    }
}
