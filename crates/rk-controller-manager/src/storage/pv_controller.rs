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
//!   `Failed`, no recycler exists); bound by the controller to a claim that
//!   bound elsewhere → unbound.
//! * **Binding** ([`PersistentVolumeController::bind`]) writes the PV
//!   `claimRef` (+ `bound-by-controller`) first, then the PV phase, the PVC
//!   `volumeName` (+ `bind-completed`, `bound-by-controller`) and the PVC
//!   status — every update `resourceVersion`-preconditioned, so concurrent
//!   workers racing for one volume lose with `Conflict` and retry.
//! * [`PvKey::PendingClaims`] retries every unbound claim when a volume
//!   becomes available or a class changes (upstream's periodic resync).
//! * A claim naming a StorageClass that is not (yet) cached, or whose
//!   class carries an unrecognised `volumeBindingMode`, is never matched
//!   statically: it stays `Pending` until the class is known (a
//!   `WaitForFirstConsumer` class seen late must not bind immediately).
//! * A volume is released only after its claim is proven gone: a cache
//!   miss or a cached claim with another UID is confirmed with a live
//!   quorum `GET` first.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::{PersistentVolume, PersistentVolumeClaim};
use rk_api_storage::StorageClass;
use rk_client_api::{GetOptions, NamespaceScope, PatchBody, PatchOptions, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};
use rk_volume_binding::{
    ANN_BETA_STORAGE_PROVISIONER, ANN_BIND_COMPLETED, ANN_BOUND_BY_CONTROLLER,
    ANN_DYNAMICALLY_PROVISIONED, ANN_SELECTED_NODE, ANN_STORAGE_PROVISIONER, BINDING_IMMEDIATE,
    BINDING_WAIT_FOR_FIRST_CONSUMER, CLAIM_BOUND, CLAIM_LOST, CLAIM_PENDING,
    NOT_SUPPORTED_PROVISIONER, RECLAIM_DELETE, RECLAIM_RECYCLE, VOLUME_AVAILABLE, VOLUME_BOUND,
    VOLUME_FAILED, VOLUME_RELEASED, access_modes_satisfied, annotation, attributes_class_matches,
    bind_claim_to_volume, bind_volume_to_claim, claim_class, claim_request_nanos,
    claim_wants_default_class, default_storage_class, find_best_match_for_claim, has_annotation,
    is_delay_binding_mode, is_volume_bound_to_claim, pv_capacity_nanos, pv_class,
    remove_annotation, set_annotation, volume_mode_mismatch,
};

use super::{ClassObj, PvObj, PvcObj};
use crate::patch::{
    encode_message_value, encode_root, meta_precondition, send_object_patch, send_status_patch,
    status_diff_patch_bytes, string_map_diff,
};
use crate::resource::Kube;
use crate::util::{ControllerContext, client_err};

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
    /// Empty class name, or a cached class with `Immediate` (or unset).
    Immediate,
    /// A cached `WaitForFirstConsumer` class.
    Delay,
    /// Class not cached, or an unrecognised binding mode: defer.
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
        Self {
            ctx,
            pvs: pvs.lister(),
            pvcs: pvcs.lister(),
            classes: classes.lister(),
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

    /// The claim's class (if cached) and its binding mode. When
    /// `spec.storageClassName` is `None` (omitted, and no beta annotation),
    /// resolves to the effective default `StorageClass` (upstream
    /// `pkg/volume/util/storageclass.go` `GetDefaultClass`: newest
    /// `creationTimestamp`, ties broken by smallest name); an explicit
    /// `Some("")` opts out and resolves to no class.
    fn class_of(&self, pvc: &PersistentVolumeClaim) -> (Option<Arc<ClassObj>>, ClassMode) {
        if claim_wants_default_class(pvc) {
            let classes = self.classes.list_all();
            let best_name = default_storage_class(classes.iter().map(|c| &c.0))
                .map(|sc| sc.metadata.name.as_str());
            return match best_name
                .and_then(|name| classes.iter().find(|c| c.metadata.name == name))
                .cloned()
            {
                Some(c) => {
                    let mode = mode_of(&c);
                    (Some(c), mode)
                }
                None => (None, ClassMode::Immediate),
            };
        }
        let name = claim_class(pvc);
        if name.is_empty() {
            return (None, ClassMode::Immediate);
        }
        match self.classes.get_cluster(name) {
            Some(c) => {
                let mode = mode_of(&c);
                (Some(c), mode)
            }
            None => (None, ClassMode::Unknown),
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
                    Box::pin(self.sync_unbound_claim(&pvc)).await
                }
            }
            PvKey::Volume(name) => Box::pin(self.sync_volume(name)).await,
            PvKey::PendingClaims => Box::pin(self.sync_pending_claims()).await,
        }
    }

    async fn sync_pending_claims(&self) -> Result<ReconcileAction, ControllerError> {
        let mut first_err = None;
        for pvc in self.pvcs.list_all() {
            if has_annotation(&pvc.metadata, ANN_BIND_COMPLETED) {
                continue;
            }
            if let Err(e) = Box::pin(self.sync_unbound_claim(&pvc)).await {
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
    ) -> Result<ReconcileAction, ControllerError> {
        if pvc.metadata.deletion_timestamp.is_some() {
            // Never retroactively assign a default StorageClass, bind an
            // Available PV, or hand off to a dynamic provisioner for an
            // unbound claim that is already terminating: binding a deleting
            // PVC to an Available PV with ReclaimPolicy=Delete would release
            // and reclaim (delete) that PV once the PVC's finalizers clear.
            return Ok(ReconcileAction::Done);
        }
        let (class, mode) = self.class_of(pvc);
        // RetroactiveDefaultStorageClass: persist the resolved effective
        // default StorageClass onto unbound claims created with omitted
        // `spec.storageClassName` (both unnamed and named `spec.volumeName`
        // claims) so matching, scheduling and provisioning all agree on the
        // class name, while explicit `Some("")` stays opted out.
        let assigned;
        let pvc = if claim_wants_default_class(pvc) {
            if let Some(sc) = class.as_deref() {
                let mut spec = serde_json::Map::new();
                spec.insert(
                    "storageClassName".to_owned(),
                    serde_json::Value::String(sc.metadata.name.clone()),
                );
                let mut root = serde_json::Map::new();
                root.insert(
                    "metadata".to_owned(),
                    serde_json::Value::Object(meta_precondition(&pvc.metadata)),
                );
                root.insert("spec".to_owned(), serde_json::Value::Object(spec));
                let bytes = encode_root(root)?;
                assigned = send_object_patch::<S, PersistentVolumeClaim>(
                    &self.ctx.sink,
                    &self.ctx.request,
                    &pvc.metadata,
                    bytes,
                    || {
                        let mut c = pvc.clone();
                        c.spec.storage_class_name = Some(sc.metadata.name.clone());
                        Kube::new(c)
                    },
                )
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
                // The class (or its mode) is not known yet: binding now
                // could bind a `WaitForFirstConsumer` claim immediately.
                // A class event re-syncs every pending claim.
                self.set_claim_phase(pvc, CLAIM_PENDING).await?;
                return Ok(ReconcileAction::RequeueAfter(PENDING_CLAIM_RESYNC));
            }
            let delay = mode == ClassMode::Delay;
            debug_assert_eq!(delay, is_delay_binding_mode(class.as_deref().map(|c| &c.0)));
            let pvs = self.pvs.list_all();
            let refs: Vec<&PersistentVolume> = pvs.iter().map(|p| &p.0).collect();
            return match find_best_match_for_claim(pvc, &refs, delay) {
                Some(pv) => self.bind(pv, pvc).await,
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
            self.bind(&pv, pvc).await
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
        let current = annotation(&pvc.metadata, ANN_STORAGE_PROVISIONER);
        let pvc = if current == Some(provisioner)
            && annotation(&pvc.metadata, ANN_BETA_STORAGE_PROVISIONER) == Some(provisioner)
        {
            pvc.clone()
        } else {
            let mut ann = serde_json::Map::new();
            ann.insert(
                ANN_STORAGE_PROVISIONER.to_owned(),
                serde_json::Value::String(provisioner.to_owned()),
            );
            ann.insert(
                ANN_BETA_STORAGE_PROVISIONER.to_owned(),
                serde_json::Value::String(provisioner.to_owned()),
            );
            let mut meta = meta_precondition(&pvc.metadata);
            meta.insert("annotations".to_owned(), serde_json::Value::Object(ann));
            let mut root = serde_json::Map::new();
            root.insert("metadata".to_owned(), serde_json::Value::Object(meta));
            let bytes = encode_root(root)?;
            send_object_patch::<S, PersistentVolumeClaim>(
                &self.ctx.sink,
                &self.ctx.request,
                &pvc.metadata,
                bytes,
                || {
                    let mut c = pvc.clone();
                    set_annotation(&mut c.metadata, ANN_STORAGE_PROVISIONER, provisioner);
                    set_annotation(&mut c.metadata, ANN_BETA_STORAGE_PROVISIONER, provisioner);
                    Kube::new(c)
                },
            )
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
            None => self.bind(&pv, pvc).await,
            Some(r) if !r.uid.is_empty() && r.uid == pvc.metadata.uid => self.bind(&pv, pvc).await,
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
    ) -> Result<ReconcileAction, ControllerError> {
        let (mut new_pv, dirty) = bind_volume_to_claim(pv, pvc);
        if dirty {
            let Some(live_pvc) = self
                .live_claim(&pvc.metadata.namespace, &pvc.metadata.name)
                .await?
            else {
                return Ok(ReconcileAction::Done);
            };
            if live_pvc.metadata.uid != pvc.metadata.uid
                || live_pvc.metadata.deletion_timestamp.is_some()
            {
                return Ok(ReconcileAction::Done);
            }
            let mut meta = meta_precondition(&pv.metadata);
            if let Some(ann) = string_map_diff(
                pv.metadata.annotations.as_ref(),
                new_pv.metadata.annotations.as_ref(),
            ) {
                meta.insert("annotations".to_owned(), serde_json::Value::Object(ann));
            }
            let mut root = serde_json::Map::new();
            root.insert("metadata".to_owned(), serde_json::Value::Object(meta));
            if new_pv.spec.claim_ref != pv.spec.claim_ref {
                let mut spec = serde_json::Map::new();
                let cref_val = match new_pv.spec.claim_ref.as_deref() {
                    Some(r) => encode_message_value(r)?,
                    None => serde_json::Value::Null,
                };
                spec.insert("claimRef".to_owned(), cref_val);
                root.insert("spec".to_owned(), serde_json::Value::Object(spec));
            }
            let bytes = encode_root(root)?;
            let fallback_pv = new_pv;
            new_pv = send_object_patch::<S, PersistentVolume>(
                &self.ctx.sink,
                &self.ctx.request,
                &pv.metadata,
                bytes,
                || Kube::new(fallback_pv),
            )
            .await?
            .0;
        }
        let new_pv = self.set_volume_phase(&new_pv, VOLUME_BOUND, "", "").await?;
        let (mut new_pvc, dirty) = bind_claim_to_volume(pvc, &new_pv);
        if dirty {
            let mut meta = meta_precondition(&pvc.metadata);
            if let Some(ann) = string_map_diff(
                pvc.metadata.annotations.as_ref(),
                new_pvc.metadata.annotations.as_ref(),
            ) {
                meta.insert("annotations".to_owned(), serde_json::Value::Object(ann));
            }
            let mut root = serde_json::Map::new();
            root.insert("metadata".to_owned(), serde_json::Value::Object(meta));
            if new_pvc.spec.volume_name != pvc.spec.volume_name {
                let mut spec = serde_json::Map::new();
                spec.insert(
                    "volumeName".to_owned(),
                    serde_json::Value::String(new_pvc.spec.volume_name.clone()),
                );
                root.insert("spec".to_owned(), serde_json::Value::Object(spec));
            }
            let bytes = encode_root(root)?;
            let fallback_pvc = new_pvc;
            new_pvc = send_object_patch::<S, PersistentVolumeClaim>(
                &self.ctx.sink,
                &self.ctx.request,
                &pvc.metadata,
                bytes,
                || Kube::new(fallback_pvc),
            )
            .await?
            .0;
        }
        self.set_claim_bound(&new_pvc, &new_pv).await?;
        Ok(ReconcileAction::Done)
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
        let mut meta = meta_precondition(&pv.metadata);
        let mut spec = serde_json::Map::new();
        if has_annotation(&pv.metadata, ANN_BOUND_BY_CONTROLLER) {
            let mut ann = serde_json::Map::new();
            ann.insert(ANN_BOUND_BY_CONTROLLER.to_owned(), serde_json::Value::Null);
            meta.insert("annotations".to_owned(), serde_json::Value::Object(ann));
            spec.insert("claimRef".to_owned(), serde_json::Value::Null);
        } else if pv.spec.claim_ref.is_some() {
            let mut cref = serde_json::Map::new();
            cref.insert("uid".to_owned(), serde_json::Value::Null);
            spec.insert("claimRef".to_owned(), serde_json::Value::Object(cref));
        }
        let mut root = serde_json::Map::new();
        root.insert("metadata".to_owned(), serde_json::Value::Object(meta));
        if !spec.is_empty() {
            root.insert("spec".to_owned(), serde_json::Value::Object(spec));
        }
        let bytes = encode_root(root)?;
        let c = send_object_patch::<S, PersistentVolume>(
            &self.ctx.sink,
            &self.ctx.request,
            &pv.metadata,
            bytes,
            || {
                let mut c = pv.clone();
                if has_annotation(&c.metadata, ANN_BOUND_BY_CONTROLLER) {
                    c.spec.claim_ref = None;
                    remove_annotation(&mut c.metadata, ANN_BOUND_BY_CONTROLLER);
                } else if let Some(r) = c.spec.claim_ref.as_deref_mut() {
                    r.uid.clear();
                }
                Kube::new(c)
            },
        )
        .await?;
        self.set_volume_phase(&c, VOLUME_AVAILABLE, "", "").await?;
        Ok(ReconcileAction::Done)
    }

    /// `reclaimVolume` for a `Released` volume.
    async fn reclaim(&self, pv: &PersistentVolume) -> Result<ReconcileAction, ControllerError> {
        if pv.status.phase == VOLUME_FAILED {
            return Ok(ReconcileAction::Done);
        }
        match pv.spec.persistent_volume_reclaim_policy.as_str() {
            RECLAIM_RECYCLE => {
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
        let mut new_status = pv.status.clone();
        if new_status.phase != phase {
            new_status.last_phase_transition_time = Some(self.ctx.now());
        }
        phase.clone_into(&mut new_status.phase);
        reason.clone_into(&mut new_status.reason);
        message.clone_into(&mut new_status.message);
        let bytes = status_diff_patch_bytes(&pv.metadata, &pv.status, &new_status, None)?;
        Ok(send_status_patch::<S, PersistentVolume>(
            &self.ctx.sink,
            &self.ctx.request,
            &pv.metadata,
            bytes,
            || {
                let mut c = pv.clone();
                c.status = new_status;
                Kube::new(c)
            },
        )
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
        let mut new_status = pvc.status.clone();
        phase.clone_into(&mut new_status.phase);
        let bytes = status_diff_patch_bytes(&pvc.metadata, &pvc.status, &new_status, None)?;
        self.ctx
            .sink
            .patch_status::<PvcObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(pvc.metadata.namespace.clone()),
                &pvc.metadata.name,
                PatchBody::merge_patch(bytes),
                &PatchOptions::default(),
            )
            .await?;
        Ok(())
    }

    /// `Bound` + the volume's access modes; `status.capacity` is
    /// initialised only on the transition to `Bound` (afterwards it belongs
    /// to volume expansion and is never reset to the PV size).
    async fn set_claim_bound(
        &self,
        pvc: &PersistentVolumeClaim,
        pv: &PersistentVolume,
    ) -> Result<(), ControllerError> {
        let s = &pvc.status;
        let to_bound = s.phase != CLAIM_BOUND;
        if !to_bound && s.access_modes == pv.spec.access_modes {
            return Ok(());
        }
        let mut new_status = pvc.status.clone();
        CLAIM_BOUND.clone_into(&mut new_status.phase);
        new_status.access_modes.clone_from(&pv.spec.access_modes);
        if to_bound {
            new_status.capacity.clone_from(&pv.spec.capacity);
        }
        let bytes = status_diff_patch_bytes(&pvc.metadata, &pvc.status, &new_status, None)?;
        self.ctx
            .sink
            .patch_status::<PvcObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(pvc.metadata.namespace.clone()),
                &pvc.metadata.name,
                PatchBody::merge_patch(bytes),
                &PatchOptions::default(),
            )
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
