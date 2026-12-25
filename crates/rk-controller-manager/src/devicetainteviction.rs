//! DRA device taint eviction controller (upstream
//! `pkg/controller/devicetainteviction`, KEP-5055).
//!
//! # Upstream v1.37.3 default
//!
//! `DRADeviceTaints` and `DRADeviceTaintRules` are GA and **default-on** in
//! v1.37 (`LockToDefault: false`, locked in 1.38), and `kube-controller-manager`
//! runs the `device-taint-eviction-controller` by default. RustKube therefore
//! runs this controller by default as well (under its own
//! `system:controller:device-taint-eviction-controller` identity, with
//! upstream's RBAC rules).
//!
//! # `NoExecute` semantics
//!
//! A scheduled pod (`spec.nodeName` set) that uses an allocated
//! `ResourceClaim` (the claim is reserved for the pod's UID and, for a
//! template-generated claim, controlled by the pod) is evicted when an
//! allocated device carries a `NoExecute` taint — published in its
//! `ResourceSlice` or applied by a `DeviceTaintRule` whose selector matches
//! the device's driver / pool / name — that the allocation result does not
//! tolerate:
//!
//! * only tolerations with `effect: NoExecute` or no effect (which matches
//!   every effect) count (upstream `claimEvictionTime`); one without
//!   `tolerationSeconds` tolerates the taint forever;
//! * otherwise the pod is evicted at the taint's `timeAdded` plus the
//!   smallest matching `tolerationSeconds` (negative counts as `0`), or at
//!   `timeAdded` when no toleration matches; the earliest time across all
//!   claims and devices wins;
//! * eviction sets `DisruptionTarget=True` (`DeletionByDeviceTaintManager`)
//!   on the pod and deletes it with a UID precondition.
//!
//! `NoSchedule` and `None` taints never evict (the scheduler alone honours
//! `NoSchedule`).
//!
//! # `DeviceTaintRule` status
//!
//! Each rule gets an `EvictionInProgress` condition, at least once per spec
//! change and at most every [`RULE_STATUS_PERIOD`] otherwise:
//! `PodsPendingEviction` (`True`) while pods using matching devices still
//! need to be evicted, then `Completed` / `NotStarted`; `NoEffect` for
//! `effect: None` (a one-time simulation of what `NoExecute` would evict);
//! `OtherEffect` for anything else.

use core::time::Duration;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_core::{Pod, PodCondition};
use rk_api_meta::{Condition, Time};
use rk_api_resource::{
    Device, DeviceRequestAllocationResult, DeviceTaint, DeviceTaintRule, DeviceToleration,
    ResourceClaim, ResourceSlice,
};
use rk_client_api::{RkClient, UpdateOptions};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::resource::Kube;
use crate::resourceclaim::{is_for_pod, is_reserved_for_pod, pod_claim_refs};
use crate::util::{ControllerContext, is_not_found, time_add_secs};
use crate::workloads::common::delete_with_uid;
use crate::workloads::nodelifecycle::DISRUPTION_TARGET;

/// `DisruptionTarget` reason of a device taint eviction.
pub const REASON_DELETION_BY_DEVICE_TAINT_MANAGER: &str = "DeletionByDeviceTaintManager";
/// `DisruptionTarget` message of a device taint eviction.
pub const DEVICE_TAINT_EVICTION_MESSAGE: &str =
    "Device Taint manager: deleting due to NoExecute taint";
/// `resource.k8s.io/v1.DeviceTaintConditionEvictionInProgress`.
pub const CONDITION_EVICTION_IN_PROGRESS: &str = "EvictionInProgress";
/// Upstream `ruleStatusPeriod`: the minimum interval between two status
/// updates of one rule (unless its spec changed).
pub const RULE_STATUS_PERIOD: Duration = Duration::from_secs(10);
/// Upstream controller name (`names.DeviceTaintEvictionController`).
pub const CONTROLLER_NAME: &str = "device-taint-eviction-controller";

const NO_EXECUTE: &str = "NoExecute";
const EFFECT_NONE: &str = "None";

type PodObj = Kube<Pod>;
/// Typed informer wrapper for `ResourceClaim`.
pub type ClaimObj = Kube<ResourceClaim>;
/// Typed informer wrapper for `ResourceSlice`.
pub type SliceObj = Kube<ResourceSlice>;
/// Typed informer wrapper for `DeviceTaintRule`.
pub type RuleObj = Kube<DeviceTaintRule>;

/// Informers watched by [`DeviceTaintEvictionController`].
#[derive(Clone)]
pub struct DeviceTaintEvictionInformers {
    /// Pods (`core/v1`).
    pub pods: SharedIndexInformer<PodObj>,
    /// ResourceClaims (`resource.k8s.io/v1`).
    pub claims: SharedIndexInformer<ClaimObj>,
    /// ResourceSlices (`resource.k8s.io/v1`).
    pub slices: SharedIndexInformer<SliceObj>,
    /// DeviceTaintRules (`resource.k8s.io/v1`).
    pub rules: SharedIndexInformer<RuleObj>,
}

impl core::fmt::Debug for DeviceTaintEvictionInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceTaintEvictionInformers")
            .finish_non_exhaustive()
    }
}

/// Workqueue key: a pod to (maybe) evict, or a rule whose status to update.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum DeviceTaintEvictionKey {
    /// `namespace/name` of a pod.
    Pod(ObjectKey),
    /// Name of a `DeviceTaintRule`.
    Rule(String),
}

/// When a pod must be evicted and the `DeviceTaintRule`s (by UID) that
/// contribute a taint.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Eviction {
    /// Eviction time.
    pub at: Time,
    /// UIDs of the contributing rules (empty: only `ResourceSlice` taints).
    pub rules: BTreeSet<String>,
}

impl Eviction {
    fn merge(acc: Option<Self>, next: Self) -> Self {
        match acc {
            None => next,
            Some(mut e) => {
                if next.at < e.at {
                    e.at = next.at;
                }
                e.rules.extend(next.rules);
                e
            }
        }
    }
}

/// Upstream `resourceclaim.ToleratesTaint`.
#[must_use]
pub fn tolerates(toleration: &DeviceToleration, taint: &DeviceTaint) -> bool {
    if !toleration.effect.is_empty() && toleration.effect != taint.effect {
        return false;
    }
    if !toleration.key.is_empty() && toleration.key != taint.key {
        return false;
    }
    match toleration.operator.as_str() {
        "" | "Equal" => toleration.value == taint.value,
        "Exists" => true,
        _ => false,
    }
}

/// Upstream `ruleMatchesDevice`: every set selector criterion matches; a
/// rule without a selector matches nothing.
#[must_use]
pub fn rule_matches_device(rule: &DeviceTaintRule, driver: &str, pool: &str, device: &str) -> bool {
    rule.spec.device_selector.as_deref().is_some_and(|sel| {
        sel.driver.as_deref().is_none_or(|d| d == driver)
            && sel.pool.as_deref().is_none_or(|p| p == pool)
            && sel.device.as_deref().is_none_or(|n| n == device)
    })
}

/// Eviction time of one `NoExecute` taint of an allocated device
/// (upstream `claimEvictionTime`), `None` when tolerated forever.
fn taint_eviction_time(
    result: &DeviceRequestAllocationResult,
    taint: &DeviceTaint,
    now: Time,
) -> Option<Time> {
    let added = taint.time_added.unwrap_or(now);
    let mut seconds: Option<i64> = None;
    for toleration in &result.tolerations {
        // Eviction taints are all `NoExecute`; an empty toleration effect
        // matches every effect ([`tolerates`]).
        if !tolerates(toleration, taint) {
            continue;
        }
        let s = toleration.toleration_seconds?;
        let s = s.max(0);
        seconds = Some(seconds.map_or(s, |cur| cur.min(s)));
    }
    Some(seconds.map_or(added, |s| time_add_secs(added, s)))
}

/// The eviction a fully allocated claim causes (upstream
/// `claimEvictionTime`): `device` looks up the published device of an
/// allocation result, `rules` are the `NoExecute` rules.
pub fn claim_eviction<'a>(
    claim: &ResourceClaim,
    device: impl Fn(&DeviceRequestAllocationResult) -> Option<&'a Device>,
    rules: &[&DeviceTaintRule],
    now: Time,
) -> Option<Eviction> {
    let allocation = claim.status.allocation.as_deref()?;
    let mut out: Option<Eviction> = None;
    for result in &allocation.devices.results {
        if let Some(dev) = device(result) {
            for taint in dev.taints.iter().filter(|t| t.effect == NO_EXECUTE) {
                if let Some(at) = taint_eviction_time(result, taint, now) {
                    out = Some(Eviction::merge(
                        out,
                        Eviction {
                            at,
                            rules: BTreeSet::new(),
                        },
                    ));
                }
            }
        }
        for rule in rules {
            if rule.spec.taint.effect != NO_EXECUTE
                || !rule_matches_device(rule, &result.driver, &result.pool, &result.device)
            {
                continue;
            }
            if let Some(at) = taint_eviction_time(result, &rule.spec.taint, now) {
                out = Some(Eviction::merge(
                    out,
                    Eviction {
                        at,
                        rules: BTreeSet::from([rule.metadata.uid.clone()]),
                    },
                ));
            }
        }
    }
    out
}

/// Published device `device` of pool `pool` of driver `driver`: from the
/// slice with the newest pool generation that lists it.
fn published_device<'a>(
    slices: &'a [Arc<SliceObj>],
    driver: &str,
    pool: &str,
    device: &str,
) -> Option<&'a Device> {
    slices
        .iter()
        .filter(|s| s.spec.driver == driver && s.spec.pool.name == pool)
        .max_by_key(|s| s.spec.pool.generation)
        .and_then(|newest| {
            let generation = newest.spec.pool.generation;
            slices
                .iter()
                .filter(|s| {
                    s.spec.driver == driver
                        && s.spec.pool.name == pool
                        && s.spec.pool.generation == generation
                })
                .find_map(|s| s.spec.devices.iter().find(|d| d.name == device))
        })
}

/// Upstream `UpdatePodCondition` with `DisruptionTarget=True`
/// (`DeletionByDeviceTaintManager`); `true` on change.
fn set_device_disruption_target(conds: &mut Vec<PodCondition>, generation: i64, now: Time) -> bool {
    let want = PodCondition {
        type_: DISRUPTION_TARGET.to_owned(),
        observed_generation: generation,
        status: "True".to_owned(),
        reason: REASON_DELETION_BY_DEVICE_TAINT_MANAGER.to_owned(),
        message: DEVICE_TAINT_EVICTION_MESSAGE.to_owned(),
        last_transition_time: now,
        ..PodCondition::default()
    };
    match conds.iter_mut().find(|c| c.type_ == DISRUPTION_TARGET) {
        Some(c)
            if c.status == want.status
                && c.reason == want.reason
                && c.message == want.message
                && c.observed_generation == want.observed_generation =>
        {
            false
        }
        Some(c) => {
            let transition = if c.status == want.status {
                c.last_transition_time
            } else {
                now
            };
            *c = PodCondition {
                last_transition_time: transition,
                ..want
            };
            true
        }
        None => {
            conds.push(want);
            true
        }
    }
}

/// Counts behind a rule's `EvictionInProgress` condition.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RuleCounts {
    /// Pods with an eviction caused (also) by the rule.
    pub pending_pods: u64,
    /// Distinct namespaces of those pods.
    pub pending_namespaces: u64,
    /// Published devices the rule selects (effect `None` only).
    pub slice_devices: u64,
    /// Allocated devices the rule selects (effect `None` only).
    pub allocated_devices: u64,
    /// Pods this controller evicted for the rule since it started.
    pub evicted_pods: u64,
}

fn plural(n: u64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Upstream `maybeUpdateRuleStatus`: the `EvictionInProgress` condition
/// (`lastTransitionTime` left to the caller).
#[must_use]
pub fn rule_condition(effect: &str, generation: i64, counts: &RuleCounts) -> Condition {
    let mut c = Condition {
        type_: CONDITION_EVICTION_IN_PROGRESS.to_owned(),
        status: "False".to_owned(),
        observed_generation: generation,
        ..Condition::default()
    };
    match effect {
        NO_EXECUTE => {
            if counts.pending_pods > 0 {
                "PodsPendingEviction".clone_into(&mut c.reason);
                "True".clone_into(&mut c.status);
                let pods_word = if counts.pending_pods == 1 {
                    "pod needs"
                } else {
                    "pods need"
                };
                c.message = if counts.pending_namespaces == 1 {
                    format!(
                        "{} {pods_word} to be evicted in 1 namespace.",
                        counts.pending_pods
                    )
                } else {
                    format!(
                        "{} {pods_word} to be evicted in {} different namespaces.",
                        counts.pending_pods, counts.pending_namespaces
                    )
                };
            } else if counts.evicted_pods > 0 {
                "Completed".clone_into(&mut c.reason);
            } else {
                "NotStarted".clone_into(&mut c.reason);
            }
        }
        EFFECT_NONE => {
            "NoEffect".clone_into(&mut c.reason);
            c.message = format!(
                "{} selected. {} selected. {} in {} if the effect was NoExecute. This information will not be updated again. Recreate the DeviceTaintRule to trigger an update.",
                plural(
                    counts.slice_devices,
                    "published device",
                    "published devices"
                ),
                plural(
                    counts.allocated_devices,
                    "allocated device",
                    "allocated devices"
                ),
                if counts.pending_pods == 1 {
                    "1 pod would be evicted".to_owned()
                } else {
                    format!("{} pods would be evicted", counts.pending_pods)
                },
                if counts.pending_namespaces == 1 {
                    "1 namespace".to_owned()
                } else {
                    format!("{} different namespaces", counts.pending_namespaces)
                },
            );
        }
        _ => {
            "OtherEffect".clone_into(&mut c.reason);
            "Eviction only happens for the NoExecute effect.".clone_into(&mut c.message);
        }
    }
    if counts.evicted_pods > 0 {
        if !c.message.is_empty() {
            c.message.push(' ');
        }
        c.message += &plural(counts.evicted_pods, "pod", "pods");
        c.message += " evicted since starting the controller.";
    }
    c
}

/// Per-rule eviction counter that avoids retaining deleted pod UIDs forever.
///
/// While an evicted pod still exists in the cluster (before its informer
/// `Deleted` event arrives), its UID stays in `in_flight` so re-run evictions
/// of the same pod are counted once. Once the pod is deleted, its UID is
/// removed from `in_flight` and folded into `finalized`, bounding memory to
/// live in-flight pods while keeping `total()` exact.
#[derive(Debug, Default)]
struct RuleEvictions {
    finalized: u64,
    in_flight: BTreeSet<String>,
}

impl RuleEvictions {
    fn total(&self) -> u64 {
        self.finalized
            .saturating_add(u64::try_from(self.in_flight.len()).unwrap_or(u64::MAX))
    }

    fn record(&mut self, pod_uid: &str) -> bool {
        self.in_flight.insert(pod_uid.to_owned())
    }

    fn rollback(&mut self, pod_uid: &str) {
        self.in_flight.remove(pod_uid);
    }

    fn finalize_pod(&mut self, pod_uid: &str) -> bool {
        if self.in_flight.remove(pod_uid) {
            self.finalized = self.finalized.saturating_add(1);
            true
        } else {
            false
        }
    }
}

/// The device taint eviction controller (see the module documentation).
pub struct DeviceTaintEvictionController<C, S> {
    ctx: ControllerContext<C, S>,
    pods: Lister<PodObj>,
    claims: Lister<ClaimObj>,
    slices: Lister<SliceObj>,
    rules: Lister<RuleObj>,
    /// Eviction counts per rule UID since the controller started (deduplicated
    /// while pods are in flight and folded into `finalized` once deleted).
    evicted: Arc<Mutex<HashMap<String, RuleEvictions>>>,
}

impl<C, S> core::fmt::Debug for DeviceTaintEvictionController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceTaintEvictionController")
            .finish_non_exhaustive()
    }
}

/// Reserved pod consumers of `claim` as pod keys.
fn reserved_pod_keys(claim: &ResourceClaim) -> impl Iterator<Item = DeviceTaintEvictionKey> + '_ {
    claim
        .status
        .reserved_for
        .iter()
        .filter(|c| c.api_group.is_empty() && c.resource == "pods")
        .map(|c| {
            DeviceTaintEvictionKey::Pod(ObjectKey::namespaced(&claim.metadata.namespace, &c.name))
        })
}

fn claim_uses(claim: &ResourceClaim, f: impl Fn(&DeviceRequestAllocationResult) -> bool) -> bool {
    claim
        .status
        .allocation
        .as_deref()
        .is_some_and(|a| a.devices.results.iter().any(f))
}

impl<C, S> DeviceTaintEvictionController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Builds the controller over `inf`'s listers.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, inf: &DeviceTaintEvictionInformers) -> Self {
        Self {
            ctx,
            pods: inf.pods.lister(),
            claims: inf.claims.lister(),
            slices: inf.slices.lister(),
            rules: inf.rules.lister(),
            evicted: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &DeviceTaintEvictionInformers,
    ) -> Result<Arc<Controller<DeviceTaintEvictionKey, Self>>, ControllerError> {
        let claims = self.claims.clone();
        let rules = self.rules.clone();
        let evicted = Arc::clone(&self.evicted);
        let ctrl = Arc::new(Controller::new(self, config)?);

        // Pods using claims: (re-)evaluate; a deleted pod finalizes any
        // in-flight eviction records for its UID and refreshes the status of
        // every evicting rule.
        {
            let rules = rules;
            let pod_evicted = Arc::clone(&evicted);
            ctrl.watch_informer_many(&inf.pods, move |ev: &InformerEvent<PodObj>| {
                let pod = ev.object();
                if matches!(ev, InformerEvent::Deleted(_)) && !pod.metadata.uid.is_empty() {
                    let mut guard = pod_evicted.lock().unwrap_or_else(PoisonError::into_inner);
                    for entry in guard.values_mut() {
                        entry.finalize_pod(&pod.metadata.uid);
                    }
                }
                let uses_claims = !pod.spec.resource_claims.is_empty()
                    || pod.status.extended_resource_claim_status.is_some();
                if !uses_claims {
                    return Vec::new();
                }
                // Gone, or newly terminating (an eviction landed): refresh
                // the status of every evicting rule.
                let finished = match ev {
                    InformerEvent::Deleted(_) => true,
                    InformerEvent::Modified { old, new } => {
                        old.metadata.deletion_timestamp.is_none()
                            && new.metadata.deletion_timestamp.is_some()
                    }
                    InformerEvent::Added(_) | InformerEvent::Resync(_) => false,
                };
                if finished {
                    return rules
                        .list_all()
                        .into_iter()
                        .filter(|r| r.spec.taint.effect == NO_EXECUTE)
                        .map(|r| DeviceTaintEvictionKey::Rule(r.metadata.name.clone()))
                        .collect();
                }
                vec![DeviceTaintEvictionKey::Pod(ObjectKey::namespaced(
                    &pod.metadata.namespace,
                    &pod.metadata.name,
                ))]
            });
        }
        // Claims: their reserved pods.
        ctrl.watch_informer_many(&inf.claims, |ev: &InformerEvent<ClaimObj>| {
            reserved_pod_keys(ev.object()).collect::<Vec<_>>()
        });
        // Slices: the reserved pods of every claim allocated from the pool.
        {
            let claims = claims.clone();
            ctrl.watch_informer_many(&inf.slices, move |ev: &InformerEvent<SliceObj>| {
                let slice = ev.object();
                let (driver, pool) = (&slice.spec.driver, &slice.spec.pool.name);
                let mut keys = Vec::new();
                for claim in claims.list_all() {
                    if claim_uses(&claim, |r| &r.driver == driver && &r.pool == pool) {
                        keys.extend(reserved_pod_keys(&claim));
                    }
                }
                keys
            });
        }
        // Rules: an immediate status update on create and on spec changes
        // (never for status-only writes, so the `None` simulation stays a
        // one-time report), plus the pods of every claim using a device the
        // old or the new rule selects.
        ctrl.watch_informer_many(&inf.rules, move |ev: &InformerEvent<RuleObj>| {
            let rule = ev.object();
            let mut keys = Vec::new();
            let (status, old) = match ev {
                InformerEvent::Added(_) => (true, None),
                InformerEvent::Modified { old, new } => (
                    old.metadata.uid != new.metadata.uid || old.spec != new.spec,
                    Some(Arc::clone(old)),
                ),
                InformerEvent::Deleted(_) => {
                    // Its eviction statistics go with it.
                    evicted
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&rule.metadata.uid);
                    (false, None)
                }
                InformerEvent::Resync(_) => (false, None),
            };
            if status {
                keys.push(DeviceTaintEvictionKey::Rule(rule.metadata.name.clone()));
            }
            for claim in claims.list_all() {
                let selected = claim_uses(&claim, |r| {
                    rule_matches_device(rule, &r.driver, &r.pool, &r.device)
                        || old
                            .as_deref()
                            .is_some_and(|o| rule_matches_device(o, &r.driver, &r.pool, &r.device))
                });
                if selected {
                    keys.extend(reserved_pod_keys(&claim));
                }
            }
            keys
        });
        Ok(ctrl)
    }

    /// Upstream `podEvictionTime` with `rules` as the evicting rules.
    fn pod_eviction(
        &self,
        pod: &Pod,
        slices: &[Arc<SliceObj>],
        rules: &[&DeviceTaintRule],
        now: Time,
    ) -> Option<Eviction> {
        if pod.spec.node_name.is_empty() {
            return None;
        }
        let mut out: Option<Eviction> = None;
        for (name, must_check_owner) in pod_claim_refs(pod) {
            let Some(claim) = self.claims.get(&pod.metadata.namespace, &name) else {
                continue;
            };
            if claim.status.allocation.is_none()
                || (must_check_owner && !is_for_pod(pod, &claim))
                || !is_reserved_for_pod(pod, &claim)
            {
                continue;
            }
            let lookup = |r: &DeviceRequestAllocationResult| {
                published_device(slices, &r.driver, &r.pool, &r.device)
            };
            if let Some(e) = claim_eviction(&claim, lookup, rules, now) {
                out = Some(Eviction::merge(out, e));
            }
        }
        out
    }

    async fn sync_pod(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(pod) = self.pods.get(key.namespace(), key.name()) else {
            return Ok(ReconcileAction::Done);
        };
        if pod.metadata.deletion_timestamp.is_some() {
            return Ok(ReconcileAction::Done);
        }
        let now = self.ctx.now();
        let slices = self.slices.list_all();
        let rules = self.rules.list_all();
        let evicting: Vec<&DeviceTaintRule> = rules
            .iter()
            .map(|r| &***r)
            .filter(|r| r.spec.taint.effect == NO_EXECUTE)
            .collect();
        let Some(eviction) = self.pod_eviction(&pod, &slices, &evicting, now) else {
            return Ok(ReconcileAction::Done);
        };
        let wait = eviction
            .at
            .unix_seconds()
            .saturating_sub(now.unix_seconds());
        if wait > 0 {
            let wait = u64::try_from(wait).unwrap_or(u64::MAX);
            return Ok(ReconcileAction::RequeueAfter(Duration::from_secs(wait)));
        }
        // Upstream `addConditionAndDeletePod`.
        let mut updated = (*pod).clone();
        let generation = updated.metadata.generation;
        if set_device_disruption_target(&mut updated.status.conditions, generation, now) {
            match self
                .ctx
                .sink
                .update_status(&self.ctx.request, &updated, &UpdateOptions::default())
                .await
            {
                Ok(_) => {}
                Err(e) if is_not_found(&e) => return Ok(ReconcileAction::Done),
                Err(e) => return Err(e),
            }
        }
        // Counted before the DELETE (rolled back when it fails): a rule
        // status refresh triggered by the pod's `deletionTimestamp` must
        // already see the eviction.
        let added = self.count_eviction(&eviction.rules, &pod.metadata.uid);
        if let Err(e) = delete_with_uid::<C, S, Pod>(&self.ctx, &pod.metadata).await {
            let mut evicted = self.evicted.lock().unwrap_or_else(PoisonError::into_inner);
            for rule in added {
                if let Some(entry) = evicted.get_mut(&rule) {
                    entry.rollback(&pod.metadata.uid);
                }
            }
            return Err(e);
        }
        Ok(ReconcileAction::Done)
    }

    /// Records the eviction of pod `pod_uid` for `rules`; returns the rules
    /// it was new for.
    fn count_eviction(&self, rules: &BTreeSet<String>, pod_uid: &str) -> Vec<String> {
        let mut evicted = self.evicted.lock().unwrap_or_else(PoisonError::into_inner);
        rules
            .iter()
            .filter(|rule| evicted.entry((*rule).clone()).or_default().record(pod_uid))
            .cloned()
            .collect()
    }

    fn rule_counts(&self, rule: &DeviceTaintRule) -> RuleCounts {
        let now = self.ctx.now();
        let slices = self.slices.list_all();
        let all_rules = self.rules.list_all();
        let simulated;
        let target: &DeviceTaintRule = if rule.spec.taint.effect == EFFECT_NONE {
            let mut r = rule.clone();
            NO_EXECUTE.clone_into(&mut r.spec.taint.effect);
            simulated = r;
            &simulated
        } else {
            rule
        };
        let evicting: Vec<&DeviceTaintRule> = all_rules
            .iter()
            .map(|r| &***r)
            .filter(|r| r.metadata.uid != rule.metadata.uid && r.spec.taint.effect == NO_EXECUTE)
            .chain(core::iter::once(target))
            .collect();
        let mut counts = RuleCounts {
            evicted_pods: self
                .evicted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&rule.metadata.uid)
                .map_or(0, RuleEvictions::total),
            ..RuleCounts::default()
        };
        if target.spec.taint.effect == NO_EXECUTE {
            let mut namespaces = BTreeSet::new();
            for pod in self.pods.list_all() {
                if pod.metadata.deletion_timestamp.is_some() {
                    continue;
                }
                let affected = self
                    .pod_eviction(&pod, &slices, &evicting, now)
                    .is_some_and(|e| e.rules.contains(&rule.metadata.uid));
                if affected {
                    counts.pending_pods += 1;
                    namespaces.insert(pod.metadata.namespace.clone());
                }
            }
            counts.pending_namespaces = u64::try_from(namespaces.len()).unwrap_or(u64::MAX);
        }
        if rule.spec.taint.effect == EFFECT_NONE {
            // Published devices of the newest generation of each pool.
            for slice in &slices {
                let newest = slices
                    .iter()
                    .filter(|s| {
                        s.spec.driver == slice.spec.driver
                            && s.spec.pool.name == slice.spec.pool.name
                    })
                    .map(|s| s.spec.pool.generation)
                    .max()
                    .unwrap_or(slice.spec.pool.generation);
                if slice.spec.pool.generation != newest {
                    continue;
                }
                for d in &slice.spec.devices {
                    if rule_matches_device(rule, &slice.spec.driver, &slice.spec.pool.name, &d.name)
                    {
                        counts.slice_devices += 1;
                    }
                }
            }
            for claim in self.claims.list_all() {
                if let Some(a) = claim.status.allocation.as_deref() {
                    for r in &a.devices.results {
                        if rule_matches_device(rule, &r.driver, &r.pool, &r.device) {
                            counts.allocated_devices += 1;
                        }
                    }
                }
            }
        }
        counts
    }

    async fn sync_rule(&self, name: &str) -> Result<ReconcileAction, ControllerError> {
        let Some(rule) = self.rules.get_cluster(name) else {
            return Ok(ReconcileAction::Done);
        };
        let now = self.ctx.now();
        let existing = rule
            .status
            .conditions
            .iter()
            .find(|c| c.type_ == CONDITION_EVICTION_IN_PROGRESS)
            .cloned();
        if let Some(c) = &existing {
            let since = now
                .unix_seconds()
                .saturating_sub(c.last_transition_time.unix_seconds());
            let period = i64::try_from(RULE_STATUS_PERIOD.as_secs()).unwrap_or(i64::MAX);
            if c.observed_generation == rule.metadata.generation && since < period {
                let wait = u64::try_from(period - since.max(0)).unwrap_or(0).max(1);
                return Ok(ReconcileAction::RequeueAfter(Duration::from_secs(wait)));
            }
        }
        let counts = self.rule_counts(&rule);
        let mut want = rule_condition(&rule.spec.taint.effect, rule.metadata.generation, &counts);
        want.last_transition_time = existing
            .as_ref()
            .map(|c| c.last_transition_time)
            .unwrap_or_default();
        if existing.as_ref() != Some(&want) {
            want.last_transition_time = now;
            let mut updated = (*rule).clone();
            let conditions = &mut updated.status.conditions;
            match conditions
                .iter_mut()
                .find(|c| c.type_ == CONDITION_EVICTION_IN_PROGRESS)
            {
                Some(c) => *c = want,
                None => conditions.push(want),
            }
            match self
                .ctx
                .sink
                .update_status(&self.ctx.request, &updated, &UpdateOptions::default())
                .await
            {
                Ok(_) => {}
                Err(e) if is_not_found(&e) => return Ok(ReconcileAction::Done),
                Err(e) => return Err(e),
            }
        }
        if rule.spec.taint.effect == NO_EXECUTE && counts.pending_pods > 0 {
            // Eviction in progress: refresh until it completes.
            return Ok(ReconcileAction::RequeueAfter(RULE_STATUS_PERIOD));
        }
        Ok(ReconcileAction::Done)
    }
}

impl<C, S> Reconciler<DeviceTaintEvictionKey> for DeviceTaintEvictionController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: DeviceTaintEvictionKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        match key {
            DeviceTaintEvictionKey::Pod(k) => Box::pin(self.sync_pod(&k)).await,
            DeviceTaintEvictionKey::Rule(name) => Box::pin(self.sync_rule(&name)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_resource::{
        AllocationResult, DeviceAllocationResult, DeviceTaintRuleSpec, DeviceTaintSelector,
        ResourceClaimStatus,
    };

    fn taint(effect: &str, added: i64) -> DeviceTaint {
        DeviceTaint {
            key: "example.com/broken".to_owned(),
            value: "yes".to_owned(),
            effect: effect.to_owned(),
            time_added: Some(Time::from_unix_seconds(added)),
        }
    }

    fn rule(uid: &str, effect: &str, device: Option<&str>) -> DeviceTaintRule {
        let mut r = DeviceTaintRule {
            spec: DeviceTaintRuleSpec {
                device_selector: Some(Box::new(DeviceTaintSelector {
                    driver: Some("gpu.example.com".to_owned()),
                    pool: Some("n1".to_owned()),
                    device: device.map(str::to_owned),
                    ..DeviceTaintSelector::default()
                })),
                taint: taint(effect, 100),
            },
            ..DeviceTaintRule::default()
        };
        r.metadata.uid = uid.to_owned();
        r
    }

    fn toleration(effect: &str, seconds: Option<i64>) -> DeviceToleration {
        DeviceToleration {
            key: "example.com/broken".to_owned(),
            operator: "Exists".to_owned(),
            effect: effect.to_owned(),
            toleration_seconds: seconds,
            ..DeviceToleration::default()
        }
    }

    fn claim(tolerations: Vec<DeviceToleration>) -> ResourceClaim {
        ResourceClaim {
            status: ResourceClaimStatus {
                allocation: Some(Box::new(AllocationResult {
                    devices: DeviceAllocationResult {
                        results: vec![DeviceRequestAllocationResult {
                            request: "gpu".to_owned(),
                            driver: "gpu.example.com".to_owned(),
                            pool: "n1".to_owned(),
                            device: "gpu-0".to_owned(),
                            tolerations,
                            ..DeviceRequestAllocationResult::default()
                        }],
                        ..DeviceAllocationResult::default()
                    },
                    ..AllocationResult::default()
                })),
                ..ResourceClaimStatus::default()
            },
            ..ResourceClaim::default()
        }
    }

    const NOW: i64 = 1_000;

    fn eviction(
        c: &ResourceClaim,
        published: Option<&Device>,
        rules: &[&DeviceTaintRule],
    ) -> Option<Eviction> {
        claim_eviction(c, |_| published, rules, Time::from_unix_seconds(NOW))
    }

    #[test]
    fn toleration_matching_follows_upstream() {
        let t = taint(NO_EXECUTE, 0);
        assert!(tolerates(&toleration("", None), &t));
        assert!(tolerates(&toleration(NO_EXECUTE, None), &t));
        assert!(!tolerates(&toleration("NoSchedule", None), &t));
        let equal = DeviceToleration {
            key: "example.com/broken".to_owned(),
            operator: "Equal".to_owned(),
            value: "yes".to_owned(),
            ..DeviceToleration::default()
        };
        assert!(tolerates(&equal, &t));
        let other = DeviceToleration {
            value: "no".to_owned(),
            ..equal.clone()
        };
        assert!(!tolerates(&other, &t));
        let bad_op = DeviceToleration {
            operator: "Lt".to_owned(),
            ..equal
        };
        assert!(!tolerates(&bad_op, &t));
    }

    #[test]
    fn no_execute_rule_evicts_at_time_added_unless_tolerated() {
        let r = rule("uid-r", NO_EXECUTE, Some("gpu-0"));
        // Untolerated: at timeAdded, attributed to the rule.
        let e = eviction(&claim(Vec::new()), None, &[&r]).unwrap();
        assert_eq!(e.at, Time::from_unix_seconds(100));
        assert_eq!(e.rules, BTreeSet::from(["uid-r".to_owned()]));
        // Tolerated forever.
        assert!(eviction(&claim(vec![toleration(NO_EXECUTE, None)]), None, &[&r]).is_none());
        // tolerationSeconds: the smallest wins; negative counts as 0.
        let c = claim(vec![
            toleration(NO_EXECUTE, Some(300)),
            toleration(NO_EXECUTE, Some(60)),
        ]);
        assert_eq!(
            eviction(&c, None, &[&r]).unwrap().at,
            Time::from_unix_seconds(160)
        );
        let c = claim(vec![toleration(NO_EXECUTE, Some(-5))]);
        assert_eq!(
            eviction(&c, None, &[&r]).unwrap().at,
            Time::from_unix_seconds(100)
        );
        // An empty effect matches all taint effects, including NoExecute
        // (v1.38 `claimEvictionTime`); `NoSchedule` does not count.
        let c = claim(vec![toleration("", None)]);
        assert!(eviction(&c, None, &[&r]).is_none());
        let c = claim(vec![toleration("", Some(30))]);
        assert_eq!(
            eviction(&c, None, &[&r]).unwrap().at,
            Time::from_unix_seconds(130)
        );
        let c = claim(vec![toleration("NoSchedule", None)]);
        assert!(eviction(&c, None, &[&r]).is_some());
        // Other device, other effects: no eviction.
        let other = rule("uid-o", NO_EXECUTE, Some("gpu-1"));
        assert!(eviction(&claim(Vec::new()), None, &[&other]).is_none());
        for effect in ["NoSchedule", "None"] {
            let r = rule("uid-x", effect, None);
            assert!(
                eviction(&claim(Vec::new()), None, &[&r]).is_none(),
                "{effect}"
            );
        }
        // `all: true` selects every device of every driver.
        let mut all = rule("uid-a", NO_EXECUTE, None);
        all.spec.device_selector = Some(Box::new(DeviceTaintSelector {
            all: Some(true),
            ..DeviceTaintSelector::default()
        }));
        assert!(rule_matches_device(&all, "nic.example.com", "p2", "nic-7"));
        assert!(eviction(&claim(Vec::new()), None, &[&all]).is_some());
        // A rule without a selector selects nothing.
        let mut none = rule("uid-n", NO_EXECUTE, None);
        none.spec.device_selector = None;
        assert!(eviction(&claim(Vec::new()), None, &[&none]).is_none());
    }

    #[test]
    fn published_no_execute_taints_evict_too() {
        let dev = Device {
            name: "gpu-0".to_owned(),
            taints: vec![taint("NoSchedule", 10), taint(NO_EXECUTE, 50)],
            ..Device::default()
        };
        let e = eviction(&claim(Vec::new()), Some(&dev), &[]).unwrap();
        assert_eq!(e.at, Time::from_unix_seconds(50));
        assert!(e.rules.is_empty());
        // The earliest of slice and rule taints wins; both are reasons.
        let r = rule("uid-r", NO_EXECUTE, None);
        let e = eviction(&claim(Vec::new()), Some(&dev), &[&r]).unwrap();
        assert_eq!(e.at, Time::from_unix_seconds(50));
        assert_eq!(e.rules.len(), 1);
    }

    #[test]
    fn rule_conditions_match_upstream_messages() {
        let pending = RuleCounts {
            pending_pods: 2,
            pending_namespaces: 1,
            evicted_pods: 1,
            ..RuleCounts::default()
        };
        let c = rule_condition(NO_EXECUTE, 3, &pending);
        assert_eq!(
            (c.status.as_str(), c.reason.as_str(), c.observed_generation),
            ("True", "PodsPendingEviction", 3)
        );
        assert_eq!(
            c.message,
            "2 pods need to be evicted in 1 namespace. 1 pod evicted since starting the controller."
        );
        let done = RuleCounts {
            evicted_pods: 3,
            ..RuleCounts::default()
        };
        let c = rule_condition(NO_EXECUTE, 1, &done);
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("False", "Completed")
        );
        assert_eq!(c.message, "3 pods evicted since starting the controller.");
        let c = rule_condition(NO_EXECUTE, 1, &RuleCounts::default());
        assert_eq!((c.reason.as_str(), c.message.as_str()), ("NotStarted", ""));
        let sim = RuleCounts {
            pending_pods: 1,
            pending_namespaces: 1,
            slice_devices: 2,
            allocated_devices: 1,
            ..RuleCounts::default()
        };
        let c = rule_condition("None", 1, &sim);
        assert_eq!(c.reason, "NoEffect");
        assert_eq!(
            c.message,
            "2 published devices selected. 1 allocated device selected. 1 pod would be evicted in 1 namespace if the effect was NoExecute. This information will not be updated again. Recreate the DeviceTaintRule to trigger an update."
        );
        let c = rule_condition("NoSchedule", 1, &RuleCounts::default());
        assert_eq!(
            (c.reason.as_str(), c.message.as_str()),
            (
                "OtherEffect",
                "Eviction only happens for the NoExecute effect."
            )
        );
    }

    #[test]
    fn disruption_target_reason_is_the_device_taint_manager() {
        let mut conds = Vec::new();
        let now = Time::from_unix_seconds(5);
        assert!(set_device_disruption_target(&mut conds, 1, now));
        assert!(!set_device_disruption_target(&mut conds, 1, now));
        let c = conds.first().cloned().unwrap_or_default();
        assert_eq!(c.reason, REASON_DELETION_BY_DEVICE_TAINT_MANAGER);
        assert_eq!(c.message, DEVICE_TAINT_EVICTION_MESSAGE);
        assert_eq!(c.status, "True");
    }

    #[test]
    fn rule_evictions_reclaims_deleted_pods_preserving_count() {
        let mut ev = RuleEvictions::default();
        assert_eq!(ev.total(), 0);
        // Deduplicates repeated evictions of the same in-flight pod.
        assert!(ev.record("pod-1"));
        assert!(!ev.record("pod-1"));
        assert!(ev.record("pod-2"));
        assert_eq!(ev.in_flight.len(), 2);
        assert_eq!(ev.finalized, 0);
        assert_eq!(ev.total(), 2);

        // Rollback removes a failed eviction without incrementing finalized.
        assert!(ev.record("pod-3"));
        assert_eq!(ev.total(), 3);
        ev.rollback("pod-3");
        assert_eq!(ev.in_flight.len(), 2);
        assert_eq!(ev.finalized, 0);
        assert_eq!(ev.total(), 2);

        // Pod deletion folds the UID into `finalized` and frees `in_flight`.
        assert!(ev.finalize_pod("pod-1"));
        assert!(!ev.finalize_pod("pod-1"));
        assert!(!ev.finalize_pod("pod-unknown"));
        assert_eq!(ev.in_flight.len(), 1);
        assert_eq!(ev.finalized, 1);
        assert_eq!(ev.total(), 2);

        assert!(ev.finalize_pod("pod-2"));
        assert!(ev.in_flight.is_empty());
        assert_eq!(ev.finalized, 2);
        assert_eq!(ev.total(), 2);
    }

    #[tokio::test]
    async fn pod_deleted_event_reclaims_in_flight_uid_and_keeps_rule_count() {
        use rk_api_core::PodResourceClaim;
        use rk_client_api::mock::{MockClient, MockWatchStream};
        use rk_client_api::{
            ClientWatchEvent, ContentFormat, RawObject, RequestContext, ResourceObject,
        };
        use rk_controller_runtime::{LiveWriteSink, RuntimeClock};
        use rk_informer::{InformerConfig, ShutdownController};

        let client = MockClient::with_format(ContentFormat::Json);
        let (pod_w_handle, pod_w_stream) = MockWatchStream::pair();
        client.enqueue_watch(pod_w_stream);

        let mut p1 = Pod::default();
        p1.metadata.namespace = "ns".to_owned();
        p1.metadata.name = "p1".to_owned();
        p1.metadata.uid = "uid-p1".to_owned();
        p1.metadata.resource_version = "1".to_owned();
        p1.spec.resource_claims.push(PodResourceClaim {
            name: "gpu".to_owned(),
            resource_claim_name: Some("c1".to_owned()),
            ..PodResourceClaim::default()
        });
        let p1_obj = Kube::new(p1);
        let p1_body = crate::resource::encode_message(&p1_obj.0, ContentFormat::Json)
            .unwrap_or_else(|e| panic!("encode pod: {e}"));
        let p1_raw = RawObject::from_body(p1_body).with_resource_version("1");
        client
            .seed_object(
                &p1_obj.object_ref().unwrap_or_else(|e| panic!("ref: {e}")),
                p1_raw.clone(),
            )
            .unwrap_or_else(|e| panic!("seed pod: {e}"));

        let inf = DeviceTaintEvictionInformers {
            pods: SharedIndexInformer::new(InformerConfig::new())
                .unwrap_or_else(|e| panic!("pods inf: {e}")),
            claims: SharedIndexInformer::new(InformerConfig::new())
                .unwrap_or_else(|e| panic!("claims inf: {e}")),
            slices: SharedIndexInformer::new(InformerConfig::new())
                .unwrap_or_else(|e| panic!("slices inf: {e}")),
            rules: SharedIndexInformer::new(InformerConfig::new())
                .unwrap_or_else(|e| panic!("rules inf: {e}")),
        };
        let shut = ShutdownController::new();
        let pod_task = {
            let pods = inf.pods.clone();
            let c = client.clone();
            let sig = shut.signal();
            tokio::spawn(async move { Box::pin(pods.run(&c, sig)).await })
        };
        inf.pods
            .wait_for_sync()
            .await
            .unwrap_or_else(|e| panic!("pod sync: {e}"));

        let ctx = ControllerContext::new(
            client.clone(),
            LiveWriteSink::new(client),
            RequestContext::default(),
            RuntimeClock::System,
        );
        let controller = DeviceTaintEvictionController::new(ctx, &inf);
        let evicted = Arc::clone(&controller.evicted);
        let r = rule("uid-rule-1", NO_EXECUTE, Some("gpu-0"));
        let added = controller.count_eviction(&BTreeSet::from(["uid-rule-1".to_owned()]), "uid-p1");
        assert_eq!(added, vec!["uid-rule-1".to_owned()]);
        assert_eq!(controller.rule_counts(&r).evicted_pods, 1);

        let ctrl = controller
            .into_controller(ControllerConfig::new("test-dte"), &inf)
            .unwrap_or_else(|e| panic!("into_controller: {e}"));

        // Deliver Deleted event for p1 through the pod informer.
        pod_w_handle.push_event(ClientWatchEvent::Deleted(p1_raw));

        tokio::time::timeout(Duration::from_secs(5), async {
            while inf.pods.lister().get("ns", "p1").is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("pod deletion not observed"));

        // `in_flight` must be empty while `finalized` and total count remain 1.
        {
            let guard = evicted.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = guard
                .get("uid-rule-1")
                .unwrap_or_else(|| panic!("missing rule entry"));
            assert!(
                entry.in_flight.is_empty(),
                "deleted pod UID leaked in in_flight: {:?}",
                entry.in_flight
            );
            assert_eq!(entry.finalized, 1);
            assert_eq!(entry.total(), 1);
        }
        assert_eq!(ctrl.reconciler().rule_counts(&r).evicted_pods, 1);

        shut.shutdown();
        let _res = pod_task.await;
    }
}
