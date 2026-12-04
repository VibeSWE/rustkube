//! `VolumeBinding` + `NodeVolumeLimits` scheduler plugins (Track 05 ×
//! Track 09) over the shared [`rk_volume_binding`] library.
//!
//! * [`VolumeState`]: the informer-fed [`VolumeBinder`] (PVC / PV assume
//!   caches, StorageClasses, CSINodes, CSIDrivers, CSIStorageCapacities,
//!   per-node pod volume usage) plus node labels.
//! * [`VolumeFilter`]: the statically dispatched kernel
//!   [`NodeExtension`] — `NodeVolumeLimits` then `VolumeBinding` Filter for
//!   every node that passed `NodeResourcesFit`, memoizing each node's
//!   [`PodVolumes`] for Reserve, plus the weighted `VolumeBinding` Score.
//! * [`bind_pod_volumes`]: the async PreBind — persists the reserved
//!   [`BindPlan`] (PV `claimRef` + `bound-by-controller`, PVC
//!   `volume.kubernetes.io/selected-node`) with `resourceVersion`
//!   preconditions, then polls until the PV controller / provisioner
//!   completed every binding (`checkBindings`), failing (→ Unreserve +
//!   retry) when a binding can no longer complete or `bind_timeout` expires.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::{PersistentVolumeClaim, Pod};
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions};
use rk_informer::InformerEvent;
use rk_scheduler_core::{ExtVerdict, FailReason, NodeExtension, NodeId};
use rk_volume_binding::{
    BindPlan, BindingCheck, ConflictReasons, NodeView, PodClaims, PodVolumes, VolumeBinder,
    check_provisioned_claim, check_static_binding,
};

use crate::objects::{
    CsiDriverObject, CsiNodeObject, CsiStorageCapacityObject, PvObject, PvcObject,
    StorageClassObject,
};
use crate::queue::ClusterEvent;

/// `VolumeBindingArgs` (+ the score weight of the default profile entry).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VolumeBindingOptions {
    /// `bindTimeoutSeconds` (default 600 s): how long PreBind waits for the
    /// PV controller / provisioner to complete the bindings.
    pub bind_timeout: Duration,
    /// PreBind completion poll period (upstream: 1 s).
    pub poll_interval: Duration,
    /// `VolumeBinding` Score weight (default `0`: upstream only scores with
    /// the `StorageCapacityScoring` gate, which is off by default).
    pub score_weight: i64,
}

impl Default for VolumeBindingOptions {
    fn default() -> Self {
        Self {
            bind_timeout: Duration::from_secs(600),
            poll_interval: Duration::from_secs(1),
            score_weight: 0,
        }
    }
}

/// A storage informer event (one variant per watched kind).
#[derive(Clone, Debug)]
pub enum VolumeEvent {
    /// `PersistentVolumeClaim`.
    Pvc(InformerEvent<PvcObject>),
    /// `PersistentVolume`.
    Pv(InformerEvent<PvObject>),
    /// `StorageClass`.
    StorageClass(InformerEvent<StorageClassObject>),
    /// `CSINode`.
    CsiNode(InformerEvent<CsiNodeObject>),
    /// `CSIDriver`.
    CsiDriver(InformerEvent<CsiDriverObject>),
    /// `CSIStorageCapacity`.
    Capacity(InformerEvent<CsiStorageCapacityObject>),
}

fn split<T>(ev: &InformerEvent<T>) -> (&Arc<T>, bool) {
    match ev {
        InformerEvent::Deleted(o) => (o, true),
        InformerEvent::Added(o)
        | InformerEvent::Resync(o)
        | InformerEvent::Modified { new: o, .. } => (o, false),
    }
}

/// Scheduler-side volume state.
#[derive(Debug, Default)]
pub struct VolumeState {
    binder: VolumeBinder,
    node_labels: HashMap<String, Arc<BTreeMap<String, String>>>,
    options: VolumeBindingOptions,
}

impl VolumeState {
    /// Empty state.
    #[must_use]
    pub fn new(options: VolumeBindingOptions) -> Self {
        Self {
            binder: VolumeBinder::new(),
            node_labels: HashMap::new(),
            options,
        }
    }

    /// Options.
    #[must_use]
    pub fn options(&self) -> VolumeBindingOptions {
        self.options
    }

    /// The binder.
    #[must_use]
    pub fn binder(&self) -> &VolumeBinder {
        &self.binder
    }

    /// Mutable binder.
    pub fn binder_mut(&mut self) -> &mut VolumeBinder {
        &mut self.binder
    }

    /// Records / forgets a node's labels.
    pub fn set_node_labels(&mut self, name: &str, labels: Option<BTreeMap<String, String>>) {
        match labels {
            Some(l) => {
                self.node_labels.insert(name.to_owned(), Arc::new(l));
            }
            None => {
                self.node_labels.remove(name);
            }
        }
    }

    /// Labels of `name` (empty when unknown).
    #[must_use]
    pub fn node_labels(&self, name: &str) -> Arc<BTreeMap<String, String>> {
        self.node_labels.get(name).cloned().unwrap_or_default()
    }

    /// Applies a storage informer event; returns the cluster event that may
    /// make unschedulable pods schedulable.
    pub fn apply(&mut self, ev: &VolumeEvent) -> ClusterEvent {
        let b = &mut self.binder;
        match ev {
            VolumeEvent::Pvc(e) => {
                let (o, del) = split(e);
                if del {
                    b.remove_pvc(&o.0.metadata.namespace, &o.0.metadata.name);
                    return ClusterEvent::NONE;
                }
                b.upsert_pvc(Arc::new(o.0.clone()));
                ClusterEvent::PVC_CHANGE
            }
            VolumeEvent::Pv(e) => {
                let (o, del) = split(e);
                if del {
                    b.remove_pv(&o.0.metadata.name);
                } else {
                    b.upsert_pv(Arc::new(o.0.clone()));
                }
                ClusterEvent::PV_CHANGE
            }
            VolumeEvent::StorageClass(e) => {
                let (o, del) = split(e);
                b.set_class(&o.0.metadata.name, (!del).then(|| Arc::new(o.0.clone())));
                ClusterEvent::STORAGE_CLASS_CHANGE
            }
            VolumeEvent::CsiNode(e) => {
                let (o, del) = split(e);
                b.set_csi_node(&o.0.metadata.name, (!del).then(|| Arc::new(o.0.clone())));
                ClusterEvent::CSI_NODE_CHANGE
            }
            VolumeEvent::CsiDriver(e) => {
                let (o, del) = split(e);
                b.set_csi_driver(&o.0.metadata.name, (!del).then(|| Arc::new(o.0.clone())));
                ClusterEvent::CSI_DRIVER_CHANGE
            }
            VolumeEvent::Capacity(e) => {
                let (o, del) = split(e);
                let key = rk_volume_binding::pvc_key(&o.0.metadata.namespace, &o.0.metadata.name);
                b.set_capacity(&key, (!del).then(|| Arc::new(o.0.clone())));
                ClusterEvent::CSI_CAPACITY_CHANGE
            }
        }
    }
}

/// Maps binder reasons onto kernel [`FailReason`]s.
#[must_use]
pub fn verdict_of(reasons: ConflictReasons) -> ExtVerdict {
    const MAP: [(ConflictReasons, FailReason); 5] = [
        (
            ConflictReasons::NODE_CONFLICT,
            FailReason::VolumeNodeConflict,
        ),
        (
            ConflictReasons::BIND_CONFLICT,
            FailReason::VolumeBindConflict,
        ),
        (
            ConflictReasons::NOT_ENOUGH_SPACE,
            FailReason::VolumeNotEnoughSpace,
        ),
        (ConflictReasons::PV_NOT_EXIST, FailReason::VolumePvNotExist),
        (
            ConflictReasons::MAX_VOLUME_COUNT,
            FailReason::MaxVolumeCountExceeded,
        ),
    ];
    MAP.iter()
        .filter(|(c, _)| reasons.contains(*c))
        .fold(ExtVerdict::PASS, |v, (_, r)| v.with(*r))
}

/// The per-cycle kernel extension for one pod with PVCs.
#[derive(Debug)]
pub struct VolumeFilter<'a> {
    state: &'a VolumeState,
    pod: &'a Pod,
    claims: &'a PodClaims,
    /// slot -> (reasons, volumes) memo (also feeds Reserve).
    memo: BTreeMap<u32, (ConflictReasons, PodVolumes)>,
}

impl<'a> VolumeFilter<'a> {
    /// Filter for `pod` whose PreFilter produced `claims`.
    #[must_use]
    pub fn new(state: &'a VolumeState, pod: &'a Pod, claims: &'a PodClaims) -> Self {
        Self {
            state,
            pod,
            claims,
            memo: BTreeMap::new(),
        }
    }

    fn evaluate(&mut self, node: NodeId, name: &str) -> &(ConflictReasons, PodVolumes) {
        let state = self.state;
        let (pod, claims) = (self.pod, self.claims);
        self.memo.entry(node.index()).or_insert_with(|| {
            let labels = state.node_labels(name);
            let view = NodeView {
                name,
                labels: &labels,
            };
            if !state.binder.volume_limits_ok(pod, view) {
                return (ConflictReasons::MAX_VOLUME_COUNT, PodVolumes::default());
            }
            state.binder.find_pod_volumes(claims, view)
        })
    }

    /// Volumes found for the selected node (Reserve input).
    #[must_use]
    pub fn take_volumes(mut self, node: NodeId) -> PodVolumes {
        self.memo
            .remove(&node.index())
            .map(|(_, v)| v)
            .unwrap_or_default()
    }
}

impl NodeExtension for VolumeFilter<'_> {
    fn active(&self) -> bool {
        true
    }

    fn filter(&mut self, node: NodeId, name: &str) -> ExtVerdict {
        verdict_of(self.evaluate(node, name).0)
    }

    fn score(&mut self, node: NodeId, name: &str) -> i64 {
        let weight = self.state.options.score_weight;
        if weight == 0 {
            return 0;
        }
        let state = self.state;
        let vols = &self.evaluate(node, name).1;
        state.binder.score(vols).saturating_mul(weight)
    }
}

#[cold]
#[inline(never)]
fn prebind_err(what: &str, err: &rk_client_api::ClientError) -> String {
    format!("binding volumes: {what}: {}", err.message())
}

/// Persists the plan's API updates (upstream `bindAPIUpdate`), returning the
/// written objects (their `resourceVersion`s are the floor for completion).
async fn write_plan<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &BindPlan,
) -> Result<(Vec<PvObject>, Vec<PvcObject>), String> {
    let opts = UpdateOptions::default();
    let mut pvs = Vec::with_capacity(plan.static_bindings.len());
    for (pv, _) in &plan.static_bindings {
        let out = client
            .update_typed(ctx, &PvObject(pv.clone()), &opts)
            .await
            .map_err(|e| prebind_err(&format!("update pv {:?}", pv.metadata.name), &e))?;
        pvs.push(out);
    }
    let mut pvcs = Vec::with_capacity(plan.provisions.len());
    for pvc in &plan.provisions {
        let out = client
            .update_typed(ctx, &PvcObject(pvc.clone()), &opts)
            .await
            .map_err(|e| prebind_err(&format!("update pvc {:?}", pvc.metadata.name), &e))?;
        pvcs.push(out);
    }
    Ok((pvs, pvcs))
}

async fn get_pv<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
) -> Result<Option<PvObject>, String> {
    match client
        .get_typed::<PvObject>(ctx, NamespaceScope::cluster(), name, &GetOptions::default())
        .await
    {
        Ok(o) => Ok(Some(o)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(prebind_err("get pv", &e)),
    }
}

async fn get_pvc<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ns: &str,
    name: &str,
) -> Result<Option<PvcObject>, String> {
    match client
        .get_typed::<PvcObject>(
            ctx,
            NamespaceScope::namespaced(ns),
            name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(o) => Ok(Some(o)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(prebind_err("get pvc", &e)),
    }
}

/// Folds one binding's state into the pass result (`Some`: stop, failed).
fn fold_check(all: &mut BindingCheck, c: BindingCheck) -> Option<BindingCheck> {
    match c {
        BindingCheck::Failed(m) => Some(BindingCheck::Failed(m)),
        BindingCheck::Pending => {
            *all = BindingCheck::Pending;
            None
        }
        BindingCheck::Complete => None,
    }
}

/// Live state of one static binding.
async fn check_static<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    expected: &PvObject,
    pvc: &PersistentVolumeClaim,
    node: NodeView<'_>,
) -> Result<BindingCheck, String> {
    let api_pv = get_pv(client, ctx, &expected.0.metadata.name).await?;
    let api_pvc = get_pvc(client, ctx, &pvc.metadata.namespace, &pvc.metadata.name).await?;
    Ok(check_static_binding(
        &expected.0,
        api_pv.as_ref().map(|o| &o.0),
        api_pvc.as_ref().map(|o| &o.0),
        node,
    ))
}

/// Live state of one dynamic provisioning.
async fn check_provision<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    expected: &PvcObject,
    node: NodeView<'_>,
) -> Result<BindingCheck, String> {
    let m = &expected.0.metadata;
    let api_pvc = get_pvc(client, ctx, &m.namespace, &m.name).await?;
    let vol = api_pvc
        .as_ref()
        .map_or("", |p| p.0.spec.volume_name.as_str());
    let api_pv = if vol.is_empty() {
        None
    } else {
        get_pv(client, ctx, vol).await?
    };
    Ok(check_provisioned_claim(
        &expected.0,
        api_pvc.as_ref().map(|o| &o.0),
        api_pv.as_ref().map(|o| &o.0),
        node,
    ))
}

/// One `checkBindings` pass over live API objects.
async fn check_once<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &BindPlan,
    written: &(Vec<PvObject>, Vec<PvcObject>),
) -> Result<BindingCheck, String> {
    let node = plan.node_view();
    let mut all = BindingCheck::Complete;
    for (pv, (_, pvc)) in written.0.iter().zip(plan.static_bindings.iter()) {
        let c = check_static(client, ctx, pv, pvc, node).await?;
        if let Some(failed) = fold_check(&mut all, c) {
            return Ok(failed);
        }
    }
    for pvc in &written.1 {
        let c = check_provision(client, ctx, pvc, node).await?;
        if let Some(failed) = fold_check(&mut all, c) {
            return Ok(failed);
        }
    }
    Ok(all)
}

/// PreBind (`BindPodVolumes`): writes `plan`, then waits (polling every
/// `poll_interval`, bounded by `bind_timeout`) until every binding is
/// complete. Any error means the pod must be unreserved and retried.
///
/// # Errors
///
/// A write / read failed, a binding can no longer complete (PV `claimRef`
/// reset, provisioning failed and `selected-node` was cleared, node affinity
/// changed) or the timeout expired.
pub async fn bind_pod_volumes<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    plan: &BindPlan,
    options: VolumeBindingOptions,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + options.bind_timeout;
    let written = Box::pin(write_plan(client, ctx, plan)).await?;
    loop {
        match Box::pin(check_once(client, ctx, plan, &written)).await? {
            BindingCheck::Complete => return Ok(()),
            BindingCheck::Failed(m) => return Err(format!("binding volumes: {m}")),
            BindingCheck::Pending => {}
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("binding volumes: timed out waiting for the condition".to_owned());
        }
        tokio::time::sleep(options.poll_interval.min(deadline - now)).await;
    }
}
