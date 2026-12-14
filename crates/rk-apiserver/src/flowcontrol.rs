//! Opt-in `flowcontrol.apiserver.k8s.io/v1` configuration maintenance and
//! live API Priority and Fairness reload ([`ApiPipeline::with_flowcontrol`]).
//!
//! * **Maintenance** (upstream `pkg/registry/flowcontrol/ensurer`, run by
//!   the `priority-and-fairness-config-producer` post-start hook): every
//!   mandatory and suggested bootstrap `FlowSchema` /
//!   `PriorityLevelConfiguration` ([`rk_apf::bootstrap_flow_schemas`],
//!   [`rk_apf::bootstrap_priority_level_configurations`]) is created when
//!   missing. An existing **mandatory** object always has its spec restored
//!   (the `exempt` level keeps its admin-tunable `spec.exempt`). An existing
//!   **suggested** object is only updated while the servers own it: the
//!   `apf.kubernetes.io/autoupdate-spec` annotation is `"true"`, or — absent
//!   / unparsable — `metadata.generation == 1`; the annotation is then
//!   normalized to that decision (`"false"` for an admin-owned object, like
//!   upstream `ReviseIfNeeded`). Admin edits under
//!   `autoupdate-spec: "false"` (or a bumped generation without the
//!   annotation) therefore survive restarts; deleted bootstrap objects are
//!   recreated. A stale server-owned suggested object that is no longer part
//!   of the bootstrap set is deleted.
//! * **Reload** (upstream `apf_controller.go` config consumer): the stored
//!   objects are compiled into the live [`ApfController`] snapshot whenever
//!   their names / UIDs / specs change, so the
//!   `X-Kubernetes-PF-FlowSchema-UID` / `X-Kubernetes-PF-PriorityLevel-UID`
//!   response headers carry the **stored** UIDs and admin changes (new
//!   schemas, concurrency shares, queuing) take effect without a restart.
//! * **Status**: every `FlowSchema`'s `Dangling` condition and every
//!   `PriorityLevelConfiguration`'s `ConcurrencyShared` condition is merged into
//!   its `/status` (field manager
//!   `api-priority-and-fairness-config-consumer-v1`), preserving conditions
//!   written by other controllers.
//!
//! The controller wakes on every committed REST write of either kind
//! ([`ApiPipeline::kick_flowcontrol`]), on [`RESYNC_INTERVAL`], and runs
//! maintenance at start and every [`MAINTENANCE_INTERVAL`].

use core::future::Future;
use core::pin::Pin;
use core::task::Poll;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_apf::{
    AUTOUPDATE_ANNOTATION, ApfController, CONDITION_CONCURRENCY_SHARED, CONDITION_DANGLING,
    bootstrap_flow_schemas, bootstrap_priority_level_configurations, mandatory_flow_schemas,
    mandatory_priority_level_configurations,
};
use rk_api_flowcontrol::{
    FlowSchema, FlowSchemaCondition, FlowSchemaStatus, PriorityLevelConfiguration,
    PriorityLevelConfigurationCondition, PriorityLevelConfigurationStatus,
};
use rk_api_meta::{DeleteOptions, ObjectMeta, Preconditions};
use rk_client_api::Identity;
use rk_store_api::KvStore;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use crate::error::ApiResult;
use crate::kind::ApiKind;
use crate::pipeline::{ApiPipeline, UpdateMode, WriteOpts};
use crate::ssa::Tracking;

/// Field manager of the bootstrap maintenance writes (upstream
/// `api-priority-and-fairness-config-producer-v1`).
pub const PRODUCER_FIELD_MANAGER: &str = "api-priority-and-fairness-config-producer-v1";
/// Field manager of the `FlowSchema` / `PriorityLevelConfiguration` status
/// writes (upstream `api-priority-and-fairness-config-consumer-v1`).
pub const CONSUMER_FIELD_MANAGER: &str = "api-priority-and-fairness-config-consumer-v1";
/// Identity of the controller's internal writes.
pub const CONTROLLER_USER: &str = "system:apiserver";
/// Periodic reload / status resync.
pub const RESYNC_INTERVAL: Duration = Duration::from_secs(30);
/// Periodic bootstrap maintenance (upstream re-ensures every minute).
pub const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

/// Live APF configuration state of a pipeline built
/// [`ApiPipeline::with_flowcontrol`].
#[derive(Debug)]
pub struct FlowControlState {
    apf: Arc<ApfController>,
    kick: Notify,
    /// `(name, uid, spec)` fingerprints of the last configuration
    /// compiled into [`Self::apf`].
    applied: Mutex<Option<Fingerprint>>,
    /// Whether persisted APF policy has been compiled from storage at least once.
    loaded: AtomicBool,
    last_error: Mutex<Option<String>>,
}

type Fingerprint = (
    Vec<(String, String, rk_api_flowcontrol::FlowSchemaSpec)>,
    Vec<(
        String,
        String,
        rk_api_flowcontrol::PriorityLevelConfigurationSpec,
    )>,
);

/// Outcome of one [`ApiPipeline::reconcile_flowcontrol`] pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReconcileOutcome {
    /// The live APF snapshot was recompiled from storage.
    pub reloaded: bool,
    /// `FlowSchema` and `PriorityLevelConfiguration` `/status` writes committed.
    pub status_writes: usize,
}

/// Outcome of one [`ApiPipeline::ensure_flowcontrol_bootstrap`] pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaintenanceOutcome {
    /// Bootstrap objects created.
    pub created: usize,
    /// Existing objects whose spec was restored.
    pub updated: usize,
    /// Stale server-owned suggested objects deleted.
    pub deleted: usize,
}

fn controller_identity() -> Identity {
    let mut id = Identity::new(CONTROLLER_USER);
    id.groups.push("system:masters".to_owned());
    id
}

/// Upstream ensurer `shouldUpdateSpec`: the annotation decides when it
/// parses as a Go bool; otherwise the servers own an object only while
/// `metadata.generation == 1`.
#[must_use]
pub fn servers_own_spec(meta: &ObjectMeta) -> bool {
    autoupdate_annotation(meta).unwrap_or(meta.generation == 1)
}

/// The `apf.kubernetes.io/autoupdate-spec` annotation as a Go bool
/// (`None` when absent or unparsable).
fn autoupdate_annotation(meta: &ObjectMeta) -> Option<bool> {
    meta.annotations
        .as_ref()
        .and_then(|a| a.get(AUTOUPDATE_ANNOTATION))
        .and_then(|v| parse_go_bool(v))
}

/// `strconv.ParseBool`.
fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// The bootstrap object as it is written: no server-assigned metadata (the
/// deterministic placeholder UID is dropped so storage assigns a real one).
fn fresh_meta(m: &ObjectMeta) -> ObjectMeta {
    ObjectMeta {
        name: m.name.clone(),
        annotations: m.annotations.clone(),
        ..ObjectMeta::default()
    }
}

/// Typed per-kind maintenance hooks.
trait Bootstrapped: ApiKind + Sized {
    type Spec: PartialEq + Clone;
    fn spec(&self) -> &Self::Spec;
    fn set_spec(&mut self, spec: Self::Spec);
    /// Mandatory spec restoration keeps admin-tunable fields of `cur`.
    fn mandatory_spec(boot: &Self, cur: &Self) -> Self::Spec {
        let _ = cur;
        boot.spec().clone()
    }
}

impl Bootstrapped for FlowSchema {
    type Spec = rk_api_flowcontrol::FlowSchemaSpec;
    fn spec(&self) -> &Self::Spec {
        &self.spec
    }
    fn set_spec(&mut self, spec: Self::Spec) {
        self.spec = spec;
    }
}

impl Bootstrapped for PriorityLevelConfiguration {
    type Spec = rk_api_flowcontrol::PriorityLevelConfigurationSpec;
    fn spec(&self) -> &Self::Spec {
        &self.spec
    }
    fn set_spec(&mut self, spec: Self::Spec) {
        self.spec = spec;
    }
    fn mandatory_spec(boot: &Self, cur: &Self) -> Self::Spec {
        let mut spec = boot.spec.clone();
        // Upstream lets admins tune the exempt level's
        // `nominalConcurrencyShares` / `lendablePercent`.
        if boot.metadata.name == rk_apf::PL_EXEMPT && cur.spec.type_ == spec.type_ {
            if let Some(e) = cur.spec.exempt.clone() {
                spec.exempt = Some(e);
            }
        }
        spec
    }
}

impl<S: KvStore> ApiPipeline<S> {
    /// Serves live `flowcontrol.apiserver.k8s.io/v1` configuration into
    /// `apf`: the REST writes of either kind wake
    /// [`Self::run_flowcontrol_controller`], which maintains the bootstrap
    /// objects and recompiles `apf` from storage.
    #[must_use]
    pub fn with_flowcontrol(mut self, apf: Arc<ApfController>) -> Self {
        self.flowcontrol = Some(Arc::new(FlowControlState {
            apf,
            kick: Notify::new(),
            applied: Mutex::new(None),
            loaded: AtomicBool::new(false),
            last_error: Mutex::new(None),
        }));
        self
    }

    /// The live APF controller ([`Self::with_flowcontrol`]).
    #[must_use]
    pub fn flowcontrol_apf(&self) -> Option<&Arc<ApfController>> {
        self.flowcontrol.as_ref().map(|s| &s.apf)
    }

    /// Whether persisted `flowcontrol.apiserver.k8s.io/v1` policy has been
    /// loaded from storage into the live [`ApfController`] at least once.
    #[must_use]
    pub fn flowcontrol_loaded(&self) -> bool {
        self.flowcontrol
            .as_ref()
            .is_some_and(|s| s.loaded.load(Ordering::Acquire))
    }

    /// The error of the last failed maintenance / reconcile pass.
    #[must_use]
    pub fn flowcontrol_error(&self) -> Option<String> {
        self.flowcontrol.as_ref().and_then(|s| {
            s.last_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }

    /// Wakes the flowcontrol controller (after a committed
    /// `flowschemas` / `prioritylevelconfigurations` write).
    pub fn kick_flowcontrol(&self) {
        if let Some(st) = &self.flowcontrol {
            st.kick.notify_one();
        }
    }

    /// Bootstrap maintenance (module docs). Idempotent; conflicts with
    /// concurrent writers are left for the next pass.
    pub async fn ensure_flowcontrol_bootstrap(&self) -> ApiResult<MaintenanceOutcome> {
        let mut out = MaintenanceOutcome::default();
        let mand_pl: Vec<String> = mandatory_priority_level_configurations()
            .into_iter()
            .map(|p| p.metadata.name)
            .collect();
        let mand_fs: Vec<String> = mandatory_flow_schemas()
            .into_iter()
            .map(|f| f.metadata.name)
            .collect();
        // Priority levels first, so new schemas never dangle.
        let pls = bootstrap_priority_level_configurations();
        Box::pin(self.ensure_kind(&pls, &mand_pl, &mut out)).await?;
        let fss = bootstrap_flow_schemas();
        Box::pin(self.ensure_kind(&fss, &mand_fs, &mut out)).await?;
        Ok(out)
    }

    async fn ensure_kind<K: Bootstrapped>(
        &self,
        boot: &[K],
        mandatory: &[String],
        out: &mut MaintenanceOutcome,
    ) -> ApiResult<()> {
        let id = controller_identity();
        let mut w = WriteOpts::new(&id, false);
        w.tracking = Tracking::Update(PRODUCER_FIELD_MANAGER);
        let mut existing: HashMap<String, K> = self
            .list_all::<K>("")
            .await?
            .into_iter()
            .map(|k| (k.meta().name.clone(), k))
            .collect();

        // Issue independent creates and updates concurrently so `RaftStore`
        // group-commits them instead of running one WAL fsync per object.
        let mut ops: Vec<BoxFut<'_, ApiResult<EnsureOp>>> = Vec::new();
        for b in boot {
            let mut want = b.clone();
            want.apply_defaults();
            let name = want.meta().name.clone();
            let is_mandatory = mandatory.contains(&name);
            match existing.remove(&name) {
                None => {
                    let mut obj = want.clone();
                    *obj.meta_mut() = fresh_meta(want.meta());
                    let w_ref = &w;
                    ops.push(Box::pin(async move {
                        match Box::pin(self.create::<K>("", obj, w_ref)).await {
                            Ok(_) => Ok(EnsureOp::Created),
                            Err(e) if e.code() == 409 => Ok(EnsureOp::Noop),
                            Err(e) => Err(e),
                        }
                    }));
                }
                Some(cur) => {
                    // Upstream `ReviseIfNeeded`: mandatory objects are
                    // always server-owned; the annotation is normalized
                    // to the ownership decision even when the spec is
                    // already current.
                    let auto = is_mandatory || servers_own_spec(cur.meta());
                    let spec = if is_mandatory {
                        K::mandatory_spec(&want, &cur)
                    } else {
                        want.spec().clone()
                    };
                    let spec_changed = auto && *cur.spec() != spec;
                    let annotation_ok = autoupdate_annotation(cur.meta()) == Some(auto);
                    if !spec_changed && annotation_ok {
                        continue;
                    }
                    let mut obj = cur;
                    if spec_changed {
                        obj.set_spec(spec);
                    }
                    if !annotation_ok {
                        obj.meta_mut()
                            .annotations
                            .get_or_insert_with(Default::default)
                            .insert(AUTOUPDATE_ANNOTATION.to_owned(), auto.to_string());
                    }
                    let w_ref = &w;
                    ops.push(Box::pin(async move {
                        match Box::pin(self.update::<K>("", &name, obj, UpdateMode::Main, w_ref))
                            .await
                        {
                            Ok(_) => Ok(EnsureOp::Updated),
                            Err(e) if e.code() == 409 || e.code() == 404 => Ok(EnsureOp::Noop),
                            Err(e) => Err(e),
                        }
                    }));
                }
            }
        }
        // Stale suggested objects the servers own (an older server's
        // bootstrap set) are removed, like upstream `RemoveUnwantedObjects`.
        for cur in existing.into_values() {
            let m = cur.meta();
            let owned = autoupdate_annotation(m) == Some(true);
            if owned && m.deletion_timestamp.is_none() {
                let name = m.name.clone();
                let opts = DeleteOptions {
                    preconditions: Some(Box::new(Preconditions {
                        uid: Some(m.uid.clone()),
                        resource_version: Some(m.resource_version.clone()),
                    })),
                    ..DeleteOptions::default()
                };
                let w_ref = &w;
                ops.push(Box::pin(async move {
                    match Box::pin(self.delete::<K>("", &name, &opts, w_ref)).await {
                        Ok(_) => Ok(EnsureOp::Deleted),
                        Err(e) if e.code() == 409 || e.code() == 404 => Ok(EnsureOp::Noop),
                        Err(e) => Err(e),
                    }
                }));
            }
        }
        for res in join_all_concurrent(ops).await {
            match res? {
                EnsureOp::Created => out.created += 1,
                EnsureOp::Updated => out.updated += 1,
                EnsureOp::Deleted => out.deleted += 1,
                EnsureOp::Noop => {}
            }
        }
        Ok(())
    }

    /// Recompiles the live APF snapshot from the stored objects when they
    /// changed and merges each `FlowSchema`'s `Dangling` condition and each
    /// `PriorityLevelConfiguration`'s `ConcurrencyShared` condition into its
    /// `/status`, preserving foreign conditions written by other controllers.
    pub async fn reconcile_flowcontrol(&self) -> ApiResult<ReconcileOutcome> {
        let Some(st) = self.flowcontrol.clone() else {
            return Ok(ReconcileOutcome::default());
        };
        let mut out = ReconcileOutcome::default();
        let fss = self.list_all::<FlowSchema>("").await?;
        let pls = self.list_all::<PriorityLevelConfiguration>("").await?;
        let fp: Fingerprint = (
            fss.iter()
                .map(|f| {
                    (
                        f.metadata.name.clone(),
                        f.metadata.uid.clone(),
                        f.spec.clone(),
                    )
                })
                .collect(),
            pls.iter()
                .map(|p| {
                    (
                        p.metadata.name.clone(),
                        p.metadata.uid.clone(),
                        p.spec.clone(),
                    )
                })
                .collect(),
        );
        {
            let mut applied = st.applied.lock().unwrap_or_else(PoisonError::into_inner);
            if applied.as_ref() != Some(&fp) {
                let _gen = st.apf.reload(&fss, &pls);
                *applied = Some(fp);
                out.reloaded = true;
            }
            st.loaded.store(true, Ordering::Release);
        }
        // Read statuses AND the object UIDs they were computed for from ONE
        // snapshot, and only write a desired condition onto the object with
        // that exact UID: a `FlowSchema` / `PriorityLevelConfiguration`
        // deleted and recreated under the same name never receives the
        // deleted object's `lastTransitionTime` (the next reload recomputes
        // it for the new UID).
        out.status_writes = Box::pin(self.write_flowcontrol_statuses(&st, fss, pls)).await?;
        Ok(out)
    }

    async fn write_flowcontrol_statuses(
        &self,
        st: &FlowControlState,
        fss: Vec<FlowSchema>,
        pls: Vec<PriorityLevelConfiguration>,
    ) -> ApiResult<usize> {
        let (want_fs, want_fs_uids, want_pl, want_pl_uids) = {
            let snap = st.apf.snapshot();
            let c = snap.classifier();
            (
                c.flow_schema_statuses().clone(),
                c.flow_schema_status_uids().clone(),
                c.priority_level_statuses().clone(),
                c.priority_level_status_uids().clone(),
            )
        };
        let id = controller_identity();
        let mut w = WriteOpts::new(&id, false);
        w.tracking = Tracking::Update(CONSUMER_FIELD_MANAGER);
        let mut status_ops: Vec<BoxFut<'_, ApiResult<bool>>> = Vec::new();
        for fs in fss {
            let Some(desired_cond) = want_fs_uids
                .get(&fs.metadata.name)
                .filter(|uid| **uid == fs.metadata.uid)
                .and_then(|_| want_fs.get(&fs.metadata.name))
                .and_then(|s| s.conditions.iter().find(|c| c.type_ == CONDITION_DANGLING))
            else {
                continue;
            };
            let Some(merged) = merge_owned_fs_condition(&fs.status, desired_cond) else {
                continue;
            };
            let name = fs.metadata.name.clone();
            let mut obj = fs;
            obj.status = merged;
            let w_ref = &w;
            status_ops.push(Box::pin(async move {
                match Box::pin(self.update::<FlowSchema>("", &name, obj, UpdateMode::Status, w_ref))
                    .await
                {
                    Ok(_) => Ok(true),
                    Err(e) if e.code() == 409 || e.code() == 404 => Ok(false),
                    Err(e) => Err(e),
                }
            }));
        }
        for pl in pls {
            let Some(desired_cond) = want_pl_uids
                .get(&pl.metadata.name)
                .filter(|uid| **uid == pl.metadata.uid)
                .and_then(|_| want_pl.get(&pl.metadata.name))
                .and_then(|s| {
                    s.conditions
                        .iter()
                        .find(|c| c.type_ == CONDITION_CONCURRENCY_SHARED)
                })
            else {
                continue;
            };
            let Some(merged) = merge_owned_pl_condition(&pl.status, desired_cond) else {
                continue;
            };
            let name = pl.metadata.name.clone();
            let mut obj = pl;
            obj.status = merged;
            let w_ref = &w;
            status_ops.push(Box::pin(async move {
                match Box::pin(self.update::<PriorityLevelConfiguration>(
                    "",
                    &name,
                    obj,
                    UpdateMode::Status,
                    w_ref,
                ))
                .await
                {
                    Ok(_) => Ok(true),
                    Err(e) if e.code() == 409 || e.code() == 404 => Ok(false),
                    Err(e) => Err(e),
                }
            }));
        }
        let mut writes = 0usize;
        for res in join_all_concurrent(status_ops).await {
            if res? {
                writes += 1;
            }
        }
        Ok(writes)
    }

    fn record_flowcontrol(&self, r: &ApiResult<()>) {
        if let Some(st) = &self.flowcontrol {
            *st.last_error.lock().unwrap_or_else(PoisonError::into_inner) =
                r.as_ref().err().map(|e| e.status().message.clone());
        }
    }

    /// One maintenance (optional) + reconcile pass, recording its error.
    pub async fn flowcontrol_pass(&self, maintain: bool) -> ApiResult<()> {
        let r = async {
            if maintain {
                let _done = Box::pin(self.ensure_flowcontrol_bootstrap()).await?;
            }
            Box::pin(self.reconcile_flowcontrol()).await.map(drop)
        }
        .await;
        self.record_flowcontrol(&r);
        r
    }

    /// The background flowcontrol controller: maintains and reconciles at
    /// once, then on every kick, [`RESYNC_INTERVAL`] (maintenance every
    /// [`MAINTENANCE_INTERVAL`] and after a failed pass), until `stop`
    /// carries a shutdown deadline (or its sender is dropped).
    pub async fn run_flowcontrol_controller(
        self: Arc<Self>,
        mut stop: watch::Receiver<Option<Instant>>,
    ) {
        let Some(st) = self.flowcontrol.clone() else {
            return;
        };
        let mut next_maintenance = Instant::now();
        let mut kicked = false;
        loop {
            // A kick may be a deleted bootstrap object: maintain at once.
            let maintain = kicked || Instant::now() >= next_maintenance;
            let ok = Box::pin(self.flowcontrol_pass(maintain)).await.is_ok();
            if maintain && ok {
                next_maintenance = Instant::now() + MAINTENANCE_INTERVAL;
            }
            let wait = if ok {
                RESYNC_INTERVAL
            } else {
                Duration::from_secs(1)
            };
            kicked = tokio::select! {
                () = st.kick.notified() => true,
                () = tokio::time::sleep(wait) => false,
                _stopped = stop.wait_for(Option::is_some) => return,
            };
        }
    }
}

enum EnsureOp {
    Created,
    Updated,
    Deleted,
    Noop,
}

/// Boxed `Send` future used for concurrent same-task polling.
pub(crate) type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Polls all independent futures concurrently on the current task, preserving
/// result order so `RaftStore`'s group commit packs independent writes into
/// a single WAL flush round.
pub(crate) async fn join_all_concurrent<T>(mut futs: Vec<BoxFut<'_, T>>) -> Vec<T> {
    let mut results: Vec<Option<T>> = (0..futs.len()).map(|_| None).collect();
    let mut remaining = futs.len();
    core::future::poll_fn(|cx| {
        for (fut, slot) in futs.iter_mut().zip(results.iter_mut()) {
            if slot.is_some() {
                continue;
            }
            if let Poll::Ready(val) = fut.as_mut().poll(cx) {
                *slot = Some(val);
                remaining -= 1;
            }
        }
        if remaining == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    results.into_iter().flatten().collect()
}

/// Merges only the controller-owned `Dangling` condition into `current`,
/// preserving any foreign conditions and returning `None` when unchanged.
fn merge_owned_fs_condition(
    current: &FlowSchemaStatus,
    desired: &FlowSchemaCondition,
) -> Option<FlowSchemaStatus> {
    let mut target = desired.clone();
    if let Some(pos) = current
        .conditions
        .iter()
        .position(|c| c.type_ == CONDITION_DANGLING)
    {
        if let Some(existing) = current.conditions.get(pos) {
            if existing.status == target.status && !existing.last_transition_time.is_zero() {
                target.last_transition_time = existing.last_transition_time;
            }
            if *existing == target {
                return None;
            }
        }
        let mut conditions = current.conditions.clone();
        if let Some(slot) = conditions.get_mut(pos) {
            *slot = target;
        }
        return Some(FlowSchemaStatus { conditions });
    }
    let mut conditions = current.conditions.clone();
    conditions.push(target);
    Some(FlowSchemaStatus { conditions })
}

/// Merges only the controller-owned `ConcurrencyShared` condition into `current`,
/// preserving any foreign conditions and returning `None` when unchanged.
fn merge_owned_pl_condition(
    current: &PriorityLevelConfigurationStatus,
    desired: &PriorityLevelConfigurationCondition,
) -> Option<PriorityLevelConfigurationStatus> {
    let mut target = desired.clone();
    if let Some(pos) = current
        .conditions
        .iter()
        .position(|c| c.type_ == CONDITION_CONCURRENCY_SHARED)
    {
        if let Some(existing) = current.conditions.get(pos) {
            if existing.status == target.status && !existing.last_transition_time.is_zero() {
                target.last_transition_time = existing.last_transition_time;
            }
            if *existing == target {
                return None;
            }
        }
        let mut conditions = current.conditions.clone();
        if let Some(slot) = conditions.get_mut(pos) {
            *slot = target;
        }
        return Some(PriorityLevelConfigurationStatus { conditions });
    }
    let mut conditions = current.conditions.clone();
    conditions.push(target);
    Some(PriorityLevelConfigurationStatus { conditions })
}

/// Subresources upstream `BasicLongRunningRequestCheck` treats as
/// long-running.
const LONG_RUNNING_SUBRESOURCES: [&str; 5] = ["attach", "exec", "proxy", "log", "portforward"];

/// Classifies an HTTP request for API Priority and Fairness exactly like
/// [`ApiPipeline::handle`] routes it (percent-decoding, legacy `/watch/`,
/// named watches, cluster-scoped namespace clearing).
///
/// Returns `None` for long-running non-watch requests (verb `proxy`, or the
/// `attach` / `exec` / `proxy` / `log` / `portforward` subresources), which
/// upstream's APF filter serves without tracking — and without the
/// `X-Kubernetes-PF-*` headers. Watches ARE tracked (their seats are held
/// only until the initial events are sent).
#[must_use]
pub fn apf_request(
    raw_method: &str,
    method: rk_wire::Method,
    target: &str,
    uri: &http::Uri,
    identity: &Identity,
) -> Option<rk_apf::RequestInfo> {
    let info = crate::rest::apf_request_info(raw_method, method, target, uri, identity);
    let long_running = info.verb == "proxy"
        || (info.is_resource_request
            && LONG_RUNNING_SUBRESOURCES.contains(&info.subresource.as_str()));
    (!long_running || info.verb == "watch").then_some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(annotation: Option<&str>, generation: i64) -> ObjectMeta {
        let mut m = ObjectMeta {
            generation,
            ..ObjectMeta::default()
        };
        if let Some(v) = annotation {
            m.annotations = Some(
                [(AUTOUPDATE_ANNOTATION.to_owned(), v.to_owned())]
                    .into_iter()
                    .collect(),
            );
        }
        m
    }

    #[test]
    fn ownership_follows_annotation_then_generation() {
        assert!(servers_own_spec(&meta(Some("true"), 9)));
        assert!(servers_own_spec(&meta(Some("T"), 9)));
        assert!(!servers_own_spec(&meta(Some("false"), 1)));
        assert!(!servers_own_spec(&meta(Some("0"), 1)));
        assert!(servers_own_spec(&meta(None, 1)));
        assert!(!servers_own_spec(&meta(None, 2)));
        assert!(servers_own_spec(&meta(Some("maybe"), 1)));
        assert!(!servers_own_spec(&meta(Some("maybe"), 3)));
    }

    #[test]
    fn exempt_level_keeps_admin_tunables() {
        let boot = rk_apf::mandatory_exempt_priority_level();
        let mut cur = boot.clone();
        if let Some(e) = cur.spec.exempt.as_deref_mut() {
            e.nominal_concurrency_shares = Some(7);
        }
        let spec = PriorityLevelConfiguration::mandatory_spec(&boot, &cur);
        assert_eq!(spec, cur.spec);
        let catch_all = rk_apf::mandatory_catch_all_priority_level();
        let mut edited = catch_all.clone();
        if let Some(l) = edited.spec.limited.as_deref_mut() {
            l.nominal_concurrency_shares = Some(1);
        }
        assert_eq!(
            PriorityLevelConfiguration::mandatory_spec(&catch_all, &edited),
            catch_all.spec
        );
    }

    #[test]
    fn long_running_requests_bypass_apf() {
        let id = Identity::new("alice");
        let classify = |m: &str, t: &str| {
            let uri: http::Uri = t.parse().expect("uri");
            apf_request(m, rk_wire::Method::parse(m), t, &uri, &id)
        };
        let list = classify("GET", "/api/v1/namespaces/ns/pods").expect("tracked");
        assert_eq!(
            (list.verb.as_str(), list.resource.as_str()),
            ("list", "pods")
        );
        let w = classify("GET", "/api/v1/namespaces/ns/pods?watch=true").expect("watch");
        assert_eq!(w.verb, "watch");
        let lease = classify(
            "PUT",
            "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/x",
        )
        .expect("tracked");
        assert_eq!(
            (
                lease.verb.as_str(),
                lease.api_group.as_str(),
                lease.name.as_str()
            ),
            ("update", "coordination.k8s.io", "x")
        );
        assert!(classify("GET", "/api/v1/namespaces/ns/pods/p/log").is_none());
        assert!(classify("POST", "/api/v1/namespaces/ns/pods/p/exec?command=ls").is_none());
        assert!(classify("GET", "/api/v1/namespaces/ns/services/s/proxy/x").is_none());
        let fs = classify("GET", "/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas/a")
            .expect("tracked");
        assert!(fs.namespace.is_empty());
        let probe = classify("GET", "/healthz").expect("tracked");
        assert!(!probe.is_resource_request);
    }

    #[test]
    fn fresh_meta_drops_placeholder_uid() {
        let fs = rk_apf::mandatory_exempt_flow_schema();
        assert!(!fs.metadata.uid.is_empty());
        let m = fresh_meta(&fs.metadata);
        assert!(m.uid.is_empty());
        assert_eq!(m.name, "exempt");
        assert_eq!(m.annotations, fs.metadata.annotations);
    }
}
