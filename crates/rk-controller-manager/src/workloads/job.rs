//! `Job` controller (upstream `pkg/controller/job`) plus the
//! `ttl-after-finished` controller (`pkg/controller/ttlafterfinished`).
//!
//! * `NonIndexed` (fixed `completions` or work-queue mode) and `Indexed`
//!   (`batch.kubernetes.io/job-completion-index` annotation + label,
//!   `JOB_COMPLETION_INDEX` env, `hostname = <job>-<index>`, user
//!   `subdomain`, failed indexes retried) completion modes, bounded by
//!   `parallelism`; excess / duplicate / already-succeeded pods are removed
//!   (upstream `activePodsForRemoval`: invalid and duplicate-index pods
//!   first, then the remaining ones ranked by `ActivePods` — unassigned /
//!   Pending / not-ready before Running + Ready). Every controller-initiated
//!   deletion (scale-down, `suspend`, duplicates) drops the tracking
//!   finalizer FIRST (RV-checked, upstream `deleteJobPods`), so such pods
//!   are never counted as failures — not even by a new leader.
//!   `completedIndexes` / `failedIndexes` are held as compact sorted
//!   intervals ([`IndexSet`]) — `"0-1000000"` is one interval, never a
//!   million entries; two consecutive indexes are written `"0,1"` — and
//!   trimmed to an (elastic) `completions` bound.
//!   Every creation plan is capped at [`MAX_POD_CREATE_BURST`] BEFORE
//!   anything is allocated.
//! * Finalizer-based tracking (`batch.kubernetes.io/job-tracking` +
//!   `status.uncountedTerminatedPods`): a finished pod is first recorded
//!   (Indexed: its index goes straight into `completedIndexes`) and that
//!   status is PERSISTED, then its finalizer is removed, then it moves into
//!   `succeeded` / `failed` — never lost, never counted twice, never an
//!   index re-run after a lost leadership / status conflict. At most
//!   [`MAX_UNCOUNTED_PODS`] finished pods are recorded per sync (the Job is
//!   re-queued until drained), so the status stays far below the object
//!   size limit. Adoption adds the finalizer, release removes it, and a
//!   tracked pod not controlled by a live Job — its controller reference
//!   stripped (orphan propagation), or pointing at a deleted Job UID even
//!   under a same-name replacement Job managed elsewhere — is queued by POD
//!   identity and released after a live read of its owner.
//! * Failure: `backoffLimit` (default 6; `OnFailure` container restarts
//!   count too; an explicit one is enforced even with
//!   `backoffLimitPerIndex`), exponential pod-recreation backoff (10s
//!   doubling to 10m on the injected clock, reset by a success or a spec
//!   change; with `backoffLimitPerIndex` computed PER INDEX from that
//!   index's own failure count, so a fresh index never waits on another's
//!   backoff), `activeDeadlineSeconds`, `podFailurePolicy` (`FailJob` /
//!   `FailIndex` / `Ignore` / `Count`), `backoffLimitPerIndex` (per-index
//!   failure count carried on `batch.kubernetes.io/job-index-failure-count`;
//!   the last failed pod of a retryable index keeps its tracking finalizer
//!   until its replacement is observed, so garbage collection can never
//!   erase the index's retry history), `maxFailedIndexes`, `successPolicy`,
//!   and `podReplacementPolicy: Failed` (terminating pods are neither
//!   failures nor replaced until they reach `Failed`, and they occupy
//!   `parallelism`). A fresh decision checks `backoffLimit`, the deadline,
//!   `maxFailedIndexes` and exhausted failed indexes BEFORE `successPolicy`;
//!   `FailureTarget` / `SuccessCriteriaMet` are set first and, once
//!   persisted, are final (a late `FailJob` pod failure never overrides
//!   `SuccessCriteriaMet`, and the deadline timer stops). The terminal
//!   `Failed` / `Complete` (+ `completionTime`) only once every pod is
//!   finalized AND none is still terminating, and `ready` never exceeds
//!   `active` (upstream status validation).
//! * `suspend` (active pods deleted, `Suspended` condition; resume resets
//!   `startTime`), `ready` / `terminating` counters, and
//!   `ttlSecondsAfterFinished` deletion (expiry recomputed from the LIVE
//!   Job before deleting, `Foreground`, `resourceVersion` precondition).
//! * Jobs with `spec.managedBy` other than `kubernetes.io/job-controller`
//!   are ignored, except for `ttlSecondsAfterFinished` (the upstream TTL
//!   controller is independent of `managedBy`).

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use rk_api_batch::{Job, JobCondition, JobStatus, PodFailurePolicy, UncountedTerminatedPods};
use rk_api_core::{ContainerStatus, EnvVar, EnvVarSource, ObjectFieldSelector, Pod};
use rk_api_meta::{DeleteOptions, LabelSelector, OwnerReference, Preconditions, Time};
use rk_client_api::{CreateOptions, GetOptions, NamespaceScope, RkClient};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ControllerExpectations, ReconcileAction,
    ReconcileContext, Reconciler, RuntimeInstant, WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};

use crate::gc::is_stale_rv;
use crate::patch::{patch_finalizers, send_status_patch, status_diff_patch_bytes};
use crate::replicaset::{DeletionTracker, expectation_requeue, slow_start_batch};
use crate::resource::Kube;
use crate::util::{
    ControllerContext, client_err, controller_ref, is_already_exists, is_namespace_terminating,
    is_not_found, is_pod_ready, new_controller_ref, phase, pod_from_template, time_add_secs,
};
use crate::workloads::common::{child_event_keys, claim_children_with, owner_key, until};
use crate::workloads::timer::DeadlineTimer;

/// Pod finalizer used for status tracking.
pub const JOB_TRACKING_FINALIZER: &str = "batch.kubernetes.io/job-tracking";
/// Completion index annotation / label.
pub const JOB_COMPLETION_INDEX: &str = "batch.kubernetes.io/job-completion-index";
/// Per-index failure count annotation (`backoffLimitPerIndex`).
pub const JOB_INDEX_FAILURE_COUNT: &str = "batch.kubernetes.io/job-index-failure-count";
/// Pod annotation carrying the index's policy-`Ignore`d failure count
/// (upstream v1.37: counted into the per-index retry backoff).
pub const JOB_INDEX_IGNORED_FAILURE_COUNT: &str =
    "batch.kubernetes.io/job-index-ignored-failure-count";
/// `batch.kubernetes.io/controller-uid`.
pub const CONTROLLER_UID_LABEL: &str = "batch.kubernetes.io/controller-uid";
/// `batch.kubernetes.io/job-name`.
pub const JOB_NAME_LABEL: &str = "batch.kubernetes.io/job-name";
/// The built-in controller's `spec.managedBy` value.
pub const JOB_CONTROLLER_NAME: &str = "kubernetes.io/job-controller";
/// Upstream default `backoffLimit`.
pub const DEFAULT_BACKOFF_LIMIT: i32 = 6;
/// Upper bound on pods created (or deleted) by ONE sync; plans are capped
/// before any allocation.
pub const MAX_POD_CREATE_BURST: usize = 500;
/// Upstream Job `BurstReplicas`-equivalent per-sync bound.
pub const JOB_BURST: usize = MAX_POD_CREATE_BURST;
/// Upstream `DefaultJobPodFailureBackOff`.
pub const POD_FAILURE_BACKOFF: Duration = Duration::from_secs(10);
/// Upstream `MaxJobPodFailureBackOff`.
pub const MAX_POD_FAILURE_BACKOFF: Duration = Duration::from_secs(600);
/// Upstream `MaxUncountedPods`: finished pods newly recorded per sync.
pub const MAX_UNCOUNTED_PODS: usize = 500;
/// Work-queue key prefix of an orphan-pod finalizer cleanup
/// (`<namespace>/pod:<name>`): `:` never appears in a Job name.
pub const ORPHAN_POD_KEY_PREFIX: &str = "pod:";
/// `Complete`.
pub const COMPLETE: &str = "Complete";
/// `Failed`.
pub const FAILED: &str = "Failed";
/// `Suspended`.
pub const SUSPENDED: &str = "Suspended";
/// `FailureTarget`.
pub const FAILURE_TARGET: &str = "FailureTarget";
/// `SuccessCriteriaMet`.
pub const SUCCESS_CRITERIA_MET: &str = "SuccessCriteriaMet";
/// `BackoffLimitExceeded`.
pub const REASON_BACKOFF_LIMIT: &str = "BackoffLimitExceeded";
/// `DeadlineExceeded`.
pub const REASON_DEADLINE: &str = "DeadlineExceeded";
/// `PodFailurePolicy`.
pub const REASON_POD_FAILURE_POLICY: &str = "PodFailurePolicy";
/// `CompletionsReached`.
pub const REASON_COMPLETIONS_REACHED: &str = "CompletionsReached";
/// `SuccessPolicy`.
pub const REASON_SUCCESS_POLICY: &str = "SuccessPolicy";
/// `MaxFailedIndexesExceeded`.
pub const REASON_MAX_FAILED_INDEXES: &str = "MaxFailedIndexesExceeded";
/// `FailedIndexes`.
pub const REASON_FAILED_INDEXES: &str = "FailedIndexes";

type JobObj = Kube<Job>;
type PodObj = Kube<Pod>;

/// `true` for `completionMode: Indexed`.
#[must_use]
pub fn is_indexed(job: &Job) -> bool {
    job.spec.completion_mode.as_deref() == Some("Indexed")
}

/// `true` when another controller manages this Job (`spec.managedBy`).
#[must_use]
pub fn is_externally_managed(job: &Job) -> bool {
    job.spec
        .managed_by
        .as_deref()
        .is_some_and(|m| m != JOB_CONTROLLER_NAME)
}

/// Upstream `onlyReplaceFailedPods`: `podReplacementPolicy: Failed`, or a
/// `podFailurePolicy` (whose rules need the terminal pod status).
#[must_use]
pub fn only_replace_failed(job: &Job) -> bool {
    job.spec.pod_replacement_policy.as_deref() == Some("Failed")
        || job.spec.pod_failure_policy.is_some()
}

/// Upstream `names.MaxGeneratedNameLength`: the longest `generateName`
/// prefix the API server keeps before appending its 5-character suffix.
const MAX_GENERATED_NAME_LENGTH: usize = 58;

/// Upstream `podGenerateNameWithIndex`: `<job>-<index>-`, with the JOB NAME
/// truncated when the prefix exceeds [`MAX_GENERATED_NAME_LENGTH`] so the
/// `-<index>-` suffix always survives (the API server's own truncation
/// would cut the index off the end instead).
#[must_use]
pub fn pod_generate_name_with_index(job_name: &str, index: u32) -> String {
    let suffix = format!("-{index}-");
    let keep = MAX_GENERATED_NAME_LENGTH.saturating_sub(suffix.len());
    let prefix = if job_name.len() + suffix.len() > MAX_GENERATED_NAME_LENGTH {
        // Job names are DNS-1123 subdomains (ASCII); stay on a character
        // boundary for anything else.
        let mut end = keep.min(job_name.len());
        while !job_name.is_char_boundary(end) {
            end -= 1;
        }
        job_name.get(..end).unwrap_or(job_name)
    } else {
        job_name
    };
    format!("{prefix}{suffix}")
}

/// The selector the Job's pods are matched with (the API-server default
/// `batch.kubernetes.io/controller-uid=<uid>` when unset).
#[must_use]
pub fn effective_selector(job: &Job) -> LabelSelector {
    job.spec
        .selector
        .as_deref()
        .cloned()
        .unwrap_or_else(|| LabelSelector {
            match_labels: Some(
                [(CONTROLLER_UID_LABEL.to_owned(), job.metadata.uid.clone())].into(),
            ),
            ..LabelSelector::default()
        })
}

/// Completion index of a pod (`None` when missing / invalid).
#[must_use]
pub fn completion_index(pod: &Pod) -> Option<u32> {
    pod.metadata
        .annotation(JOB_COMPLETION_INDEX)
        .or_else(|| pod.metadata.label(JOB_COMPLETION_INDEX))
        .and_then(|v| v.parse::<u32>().ok())
}

/// Upstream `jobCtx.succeeded` of a NonIndexed Job: the persisted
/// `succeeded` plus the tracked successes still pending in
/// `uncountedTerminatedPods.succeeded` (a removal the shared finalizer
/// budget deferred). Each UID is in exactly one of the two — `track` moves
/// it once its finalizer goes, and [`project_full_snapshot`] only adds
/// successes beyond the recorded batch — so it is counted once. Both the
/// termination decision and `manage` use it: completed work is never
/// re-launched while its record drains, and `status.succeeded` itself
/// stays untouched until then. (An Indexed Job's `succeeded` already
/// counts every recorded completed index.)
fn effective_succeeded(job: &Job) -> i32 {
    let st = &job.status;
    if is_indexed(job) {
        return st.succeeded;
    }
    let pending = st
        .uncounted_terminated_pods
        .as_deref()
        .map_or(0, |u| u.succeeded.len());
    st.succeeded
        .saturating_add(i32::try_from(pending).unwrap_or(i32::MAX))
}

fn completions_bound(job: &Job) -> u32 {
    u32::try_from(job.spec.completions.unwrap_or(1).max(0)).unwrap_or(0)
}

fn valid_index(job: &Job, pod: &Pod) -> Option<u32> {
    completion_index(pod).filter(|i| *i < completions_bound(job))
}

/// A set of completion indexes as compact, sorted, disjoint, non-adjacent
/// inclusive intervals (upstream `orderedIntervals`). Memory is bounded by
/// the number of intervals, never by the number of indexes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexSet(Vec<(u32, u32)>);

impl IndexSet {
    /// Parses `"1,3-5"` (upstream `parseIndexesFromString`), dropping
    /// invalid parts and every index `>= bound`.
    #[must_use]
    pub fn parse(s: &str, bound: u32) -> Self {
        let mut v: Vec<(u32, u32)> = Vec::new();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            if let (Ok(a), Ok(b)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                if a <= b && a < bound {
                    v.push((a, b.min(bound - 1)));
                }
            }
        }
        v.sort_unstable();
        let mut out: Vec<(u32, u32)> = Vec::with_capacity(v.len());
        for (a, b) in v {
            match out.last_mut() {
                Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
                _ => out.push((a, b)),
            }
        }
        Self(out)
    }

    /// The intervals.
    #[must_use]
    pub fn intervals(&self) -> &[(u32, u32)] {
        &self.0
    }

    /// `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Membership (binary search).
    #[must_use]
    pub fn contains(&self, i: u32) -> bool {
        let at = self.0.partition_point(|&(_, e)| e < i);
        self.0.get(at).is_some_and(|&(s, _)| s <= i)
    }

    /// Number of indexes.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.0
            .iter()
            .map(|&(s, e)| u64::from(e) - u64::from(s) + 1)
            .sum()
    }

    /// Inserts `i`; returns `true` when it was new.
    pub fn insert(&mut self, i: u32) -> bool {
        let at = self.0.partition_point(|&(_, e)| e < i);
        if self.0.get(at).is_some_and(|&(s, _)| s <= i) {
            return false;
        }
        let joins_left = at > 0
            && self
                .0
                .get(at - 1)
                .is_some_and(|&(_, e)| e.checked_add(1) == Some(i));
        let joins_right = self
            .0
            .get(at)
            .is_some_and(|&(s, _)| i.checked_add(1) == Some(s));
        match (joins_left, joins_right) {
            (true, true) => {
                let right = self.0.remove(at);
                if let Some(l) = self.0.get_mut(at - 1) {
                    l.1 = right.1;
                }
            }
            (true, false) => {
                if let Some(l) = self.0.get_mut(at - 1) {
                    l.1 = i;
                }
            }
            (false, true) => {
                if let Some(r) = self.0.get_mut(at) {
                    r.0 = i;
                }
            }
            (false, false) => self.0.insert(at, (i, i)),
        }
        true
    }

    /// Union.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let mut v: Vec<(u32, u32)> = self.0.iter().chain(other.0.iter()).copied().collect();
        v.sort_unstable();
        let mut out: Vec<(u32, u32)> = Vec::with_capacity(v.len());
        for (a, b) in v {
            match out.last_mut() {
                Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
                _ => out.push((a, b)),
            }
        }
        Self(out)
    }

    /// Up to `n` indexes in `0..bound` that are NOT in the set and not
    /// `skip`-ped, ascending. Walks only the gaps (plus skipped indexes),
    /// never the covered intervals.
    #[must_use]
    pub fn first_missing(&self, bound: u32, skip: impl Fn(u32) -> bool, n: usize) -> Vec<u32> {
        let mut out = Vec::with_capacity(n.min(MAX_POD_CREATE_BURST));
        let mut cursor = 0u32;
        let gap = |from: u32, to: u32, out: &mut Vec<u32>| {
            for i in from..to {
                if out.len() >= n {
                    return;
                }
                if !skip(i) {
                    out.push(i);
                }
            }
        };
        for &(s, e) in &self.0 {
            if out.len() >= n || cursor >= bound {
                return out;
            }
            gap(cursor, s.min(bound), &mut out);
            cursor = e.saturating_add(1);
        }
        if cursor < bound {
            gap(cursor, bound, &mut out);
        }
        out
    }

    /// Upstream v1.37 `orderedIntervals.String`: `a-b` only for runs of
    /// three or more (`"0,1"` for two consecutive indexes).
    #[must_use]
    pub fn format(&self) -> String {
        let mut out = String::new();
        for &(s, e) in &self.0 {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(&s.to_string());
            if e > s {
                out.push(if e == s + 1 { ',' } else { '-' });
                out.push_str(&e.to_string());
            }
        }
        out
    }
}

fn has_tracking_finalizer(pod: &Pod) -> bool {
    pod.metadata
        .finalizers
        .iter()
        .any(|f| f == JOB_TRACKING_FINALIZER)
}

fn is_terminating(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_some()
        && pod.status.phase != phase::SUCCEEDED
        && pod.status.phase != phase::FAILED
}

/// Upstream `isPodFailed`: `Failed`, or — unless the Job only replaces
/// `Failed` pods — deleted before it succeeded.
fn is_pod_failed(pod: &Pod, job: &Job) -> bool {
    if pod.status.phase == phase::FAILED {
        return true;
    }
    !only_replace_failed(job)
        && pod.metadata.deletion_timestamp.is_some()
        && pod.status.phase != phase::SUCCEEDED
}

fn is_active(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_none()
        && pod.status.phase != phase::SUCCEEDED
        && pod.status.phase != phase::FAILED
}

fn exit_codes(pod: &Pod, container: Option<&str>) -> Vec<i32> {
    pod.status
        .init_container_statuses
        .iter()
        .chain(pod.status.container_statuses.iter())
        .filter(|c| container.is_none_or(|n| n == c.name))
        .filter_map(|c| c.state.terminated.as_deref().map(|t| t.exit_code))
        .collect()
}

/// Upstream `matchPodFailurePolicy`: the action of the first matching rule.
#[must_use]
pub fn match_pod_failure_policy<'a>(policy: &'a PodFailurePolicy, pod: &Pod) -> Option<&'a str> {
    for rule in policy.rules.as_deref().unwrap_or_default() {
        let matched = if let Some(req) = rule.on_exit_codes.as_deref() {
            let values = req.values.as_deref().unwrap_or_default();
            exit_codes(pod, req.container_name.as_deref())
                .into_iter()
                .any(|code| match req.operator.as_str() {
                    "In" => values.contains(&code),
                    "NotIn" => code != 0 && !values.contains(&code),
                    _ => false,
                })
        } else {
            rule.on_pod_conditions.iter().any(|pat| {
                let want = if pat.status.is_empty() {
                    "True"
                } else {
                    pat.status.as_str()
                };
                pod.status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == pat.type_ && c.status == want)
            })
        };
        if matched {
            return Some(rule.action.as_str());
        }
    }
    None
}

fn policy_action<'a>(job: &'a Job, pod: &Pod) -> Option<&'a str> {
    job.spec
        .pod_failure_policy
        .as_deref()
        .and_then(|p| match_pod_failure_policy(p, pod))
}

fn condition_true(st: &JobStatus, type_: &str) -> bool {
    st.conditions
        .iter()
        .any(|c| c.type_ == type_ && c.status == "True")
}

/// `true` once the Job has a terminal `Complete` / `Failed` condition.
#[must_use]
pub fn is_finished(job: &Job) -> bool {
    condition_true(&job.status, COMPLETE) || condition_true(&job.status, FAILED)
}

fn finish_time(job: &Job) -> Option<Time> {
    job.status
        .conditions
        .iter()
        .find(|c| (c.type_ == COMPLETE || c.type_ == FAILED) && c.status == "True")
        .map(|c| c.last_transition_time)
}

/// Upstream `ensureJobConditionStatus`: sets / updates a condition; a
/// `False` condition is only written over an existing one. Returns `true`
/// when anything changed.
pub fn set_job_condition(
    st: &mut JobStatus,
    type_: &str,
    status: &str,
    reason: &str,
    message: &str,
    now: Time,
) -> bool {
    if let Some(c) = st.conditions.iter_mut().find(|c| c.type_ == type_) {
        if c.status == status && c.reason == reason && c.message == message {
            return false;
        }
        if c.status != status {
            c.last_transition_time = now;
        }
        status.clone_into(&mut c.status);
        reason.clone_into(&mut c.reason);
        message.clone_into(&mut c.message);
        c.last_probe_time = now;
        return true;
    }
    if status != "True" {
        return false;
    }
    st.conditions.push(JobCondition {
        type_: type_.to_owned(),
        status: status.to_owned(),
        last_probe_time: now,
        last_transition_time: now,
        reason: reason.to_owned(),
        message: message.to_owned(),
    });
    true
}

/// `true` when some `successPolicy` rule matches (see
/// [`success_policy_match`]).
#[must_use]
pub fn success_policy_met(job: &Job, completed: &IndexSet) -> bool {
    success_policy_match(job, completed).is_some()
}

/// Upstream `matchSuccessPolicy` over the completed indexes: the index of
/// the FIRST matching rule.
#[must_use]
pub fn success_policy_match(job: &Job, completed: &IndexSet) -> Option<usize> {
    let policy = job.spec.success_policy.as_deref()?;
    let bound = completions_bound(job);
    policy
        .rules
        .as_deref()
        .unwrap_or_default()
        .iter()
        .position(|rule| {
            let (count, all) = match rule.succeeded_indexes.as_deref() {
                Some(s) => {
                    let want = IndexSet::parse(s, bound);
                    let hit: u64 = want
                        .intervals()
                        .iter()
                        .map(|&(a, b)| {
                            completed
                                .intervals()
                                .iter()
                                .map(|&(c, d)| {
                                    let (lo, hi) = (a.max(c), b.min(d));
                                    if lo <= hi {
                                        u64::from(hi) - u64::from(lo) + 1
                                    } else {
                                        0
                                    }
                                })
                                .sum::<u64>()
                        })
                        .sum();
                    (hit, hit == want.total() && !want.is_empty())
                }
                None => (completed.total(), false),
            };
            match rule.succeeded_count {
                Some(c) => count >= u64::try_from(c.max(0)).unwrap_or(0),
                None => all,
            }
        })
}

/// Informers the Job controller watches.
#[derive(Clone)]
pub struct JobInformers {
    /// Jobs.
    pub jobs: SharedIndexInformer<JobObj>,
    /// Pods.
    pub pods: SharedIndexInformer<PodObj>,
}

impl core::fmt::Debug for JobInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JobInformers").finish_non_exhaustive()
    }
}

/// Terminal outcome decided for a Job in one sync.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Outcome {
    Fail(&'static str, String),
    Succeed(&'static str, String),
}

/// Newly finished tracked pods, classified.
#[derive(Default)]
struct Finished {
    /// NonIndexed succeeded pods (go through `uncounted.succeeded`).
    succeeded: Vec<String>,
    /// Indexed: newly completed indexes (persisted first, no UID tracking).
    new_indexes: Vec<u32>,
    /// Pods counted as failed.
    failed: Vec<String>,
    /// Pods whose finalizer is removed without counting (policy `Ignore`,
    /// controller-initiated terminations, already-completed indexes).
    finalize_only: Vec<String>,
    /// Indexes failed permanently (`FailIndex` / `backoffLimitPerIndex`).
    failed_indexes: Vec<u32>,
    fail_job: bool,
    /// New successes / failures for the recreation backoff.
    successes: usize,
    failures: usize,
    /// [`MAX_UNCOUNTED_PODS`] reached: more finished pods await the next
    /// sync.
    truncated: bool,
}

/// The tracking-finalizer removals ONE Job sync may still issue: a single
/// [`JOB_BURST`] allowance shared by bulk orphan cleanup, status tracking
/// and scale-down / duplicate deletion, so no path starts a fresh burst
/// (a suspended Job with 500 `Ignore`d failures and 500 tracked active
/// pods drains in two syncs, never 1,000 removals in one).
#[derive(Debug)]
struct FinalizerBudget {
    remaining: usize,
    /// A removal (or a deletion needing one) was deferred: the Job is
    /// re-queued at once to drain the rest.
    exhausted: bool,
}

impl FinalizerBudget {
    const fn new() -> Self {
        Self {
            remaining: JOB_BURST,
            exhausted: false,
        }
    }

    /// Spends one removal; `false` (and `exhausted`) once none is left.
    fn take(&mut self) -> bool {
        if self.remaining == 0 {
            self.exhausted = true;
            return false;
        }
        self.remaining -= 1;
        true
    }

    /// The immediate requeue draining deferred removals (or, `truncated`,
    /// finished pods beyond this sync's status batch).
    fn drain(&self, truncated: bool) -> Option<ReconcileAction> {
        (truncated || self.exhausted).then_some(ReconcileAction::RequeueAfter(Duration::ZERO))
    }
}

/// [`JobController::claim_pods`] result.
struct Claimed {
    /// The claimed pods.
    pods: Vec<Arc<PodObj>>,
    /// A selector-mismatch release the shared budget could not cover was
    /// deferred (the pod keeps its controller ref and finalizer but is not
    /// in `pods`).
    deferred_release: bool,
}

/// Desired writes of one `manageJob` pass.
#[derive(Default)]
struct Plan {
    creates: Vec<Option<u32>>,
    /// Duplicates / invalid indexes.
    deletes: Vec<Arc<PodObj>>,
    /// Parallelism scale-down / suspend.
    scale_down: Vec<Arc<PodObj>>,
}

/// One sync's pod snapshot.
struct Snapshot<'a> {
    pods: &'a [Arc<PodObj>],
    active: &'a [Arc<PodObj>],
    /// Pods whose finalizer removal is in flight.
    removing: &'a HashSet<String>,
    /// Upstream `podsWithDelayedDeletionPerIndex`.
    delayed: &'a BTreeMap<u32, Arc<PodObj>>,
    /// First observations of timestamp-less failed pods ([`FirstSeen`]).
    first_seen: &'a HashMap<String, Time>,
}

/// `Job` reconciler.
pub struct JobController<C, S> {
    ctx: ControllerContext<C, S>,
    job_lister: Lister<JobObj>,
    pod_lister: Lister<PodObj>,
    expectations: ControllerExpectations<ObjectKey>,
    deletions: DeletionTracker,
    finalizers: FinalizerExpectations,
    own_writes: OwnWrites,
    backoff: PodBackoff,
    first_seen: FirstSeen,
    timer: DeadlineTimer<ObjectKey>,
}

impl<C, S> core::fmt::Debug for JobController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JobController")
            .field("expectations", &self.expectations)
            .finish_non_exhaustive()
    }
}

/// Per Job, a set of pod UIDs — upstream `finalizerExpectations`: the pod
/// UIDs whose tracking-finalizer removal was issued but not yet observed
/// by the pod informer (such pods are never classified, or counted, again
/// from a stale cache). Entries are dropped on observation, so memory
/// stays bounded by in-flight operations.
#[derive(Clone, Debug, Default)]
pub struct FinalizerExpectations(Arc<Mutex<HashMap<ObjectKey, HashSet<String>>>>);

impl FinalizerExpectations {
    fn with<R>(&self, f: impl FnOnce(&mut HashMap<ObjectKey, HashSet<String>>) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Records `uid` for `key`.
    pub fn expect(&self, key: &ObjectKey, uid: &str) {
        self.with(|m| m.entry(key.clone()).or_default().insert(uid.to_owned()));
    }

    /// Drops `uid` for `key`.
    pub fn observed(&self, key: &ObjectKey, uid: &str) {
        self.with(|m| {
            if let Some(set) = m.get_mut(key) {
                set.remove(uid);
                if set.is_empty() {
                    m.remove(key);
                }
            }
        });
    }

    /// UIDs recorded for `key`.
    #[must_use]
    pub fn pending(&self, key: &ObjectKey) -> HashSet<String> {
        self.with(|m| m.get(key).cloned().unwrap_or_default())
    }

    /// Drops everything recorded for `key`.
    pub fn forget(&self, key: &ObjectKey) {
        self.with(|m| m.remove(key));
    }

    /// Drops everything.
    pub fn clear(&self) {
        self.with(HashMap::clear);
    }
}

/// Upstream `backoffRecord`: failures since the last success and when the
/// last one was observed (injected monotonic clock), per Job; reset by a
/// success or a spec (generation) change, dropped with the Job.
#[derive(Clone, Copy, Debug)]
struct BackoffRecord {
    generation: i64,
    failures: u32,
    last: Option<RuntimeInstant>,
}

#[derive(Debug, Default)]
struct PodBackoff(Mutex<HashMap<ObjectKey, BackoffRecord>>);

impl PodBackoff {
    fn with<R>(&self, f: impl FnOnce(&mut HashMap<ObjectKey, BackoffRecord>) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn record(
        &self,
        key: &ObjectKey,
        generation: i64,
        successes: usize,
        failures: usize,
        now: RuntimeInstant,
    ) {
        self.with(|m| {
            let r = m.entry(key.clone()).or_insert(BackoffRecord {
                generation,
                failures: 0,
                last: None,
            });
            if r.generation != generation || successes > 0 {
                *r = BackoffRecord {
                    generation,
                    failures: 0,
                    last: None,
                };
            }
            if failures > 0 {
                r.failures = r
                    .failures
                    .saturating_add(u32::try_from(failures).unwrap_or(u32::MAX));
                r.last = Some(now);
            }
            if r.failures == 0 {
                m.remove(key);
            }
        });
    }

    /// Upstream `getRemainingTimeForFailuresCount`.
    fn remaining(&self, key: &ObjectKey, now: RuntimeInstant) -> Duration {
        self.with(|m| {
            let Some(BackoffRecord {
                failures,
                last: Some(last),
                ..
            }) = m.get(key).copied()
            else {
                return Duration::ZERO;
            };
            failure_backoff(failures).saturating_sub(now.saturating_duration_since(last))
        })
    }

    fn forget(&self, key: &ObjectKey) {
        self.with(|m| m.remove(key));
    }
}

/// Upstream `getRemainingTimeForFailuresCount`'s delay: 10s doubling per
/// failure, capped at 10m (`0` failures: none).
#[must_use]
pub fn failure_backoff(failures: u32) -> Duration {
    if failures == 0 {
        return Duration::ZERO;
    }
    let mut d = POD_FAILURE_BACKOFF;
    for _ in 1..failures {
        d = d.saturating_mul(2);
        if d >= MAX_POD_FAILURE_BACKOFF {
            return MAX_POD_FAILURE_BACKOFF;
        }
    }
    d
}

/// Upstream `latestFinishTime`: the latest `finishedAt` across `statuses`
/// on top of `prev` — `None` as soon as one of them has not terminated.
fn latest_finish<'a>(
    prev: Option<Time>,
    statuses: impl IntoIterator<Item = &'a ContainerStatus>,
) -> Option<Time> {
    let mut latest = prev;
    for c in statuses {
        match c.state.terminated.as_deref().map(|t| t.finished_at) {
            Some(t) if !t.is_zero() => latest = Some(latest.map_or(t, |l| l.max(t))),
            _ => return None,
        }
    }
    latest
}

/// Upstream v1.37 `getFinishTimeFromContainers` (`backoff_utils.go`): the
/// regular containers, then the restartable init (sidecar) containers —
/// which always finish after the regular ones.
fn containers_finish_time(pod: &Pod) -> Option<Time> {
    let regular = latest_finish(None, &pod.status.container_statuses);
    latest_finish(
        regular,
        pod.status
            .init_container_statuses
            .iter()
            .filter(|c| is_sidecar(pod, &c.name)),
    )
}

/// Upstream `getFinishedTime`: when a failed pod finished, from what the
/// API persisted (so a restarted controller resumes the per-index backoff
/// where it was): the latest container `finishedAt` (every regular AND
/// sidecar container terminated), else a `Ready=False` /
/// `DisruptionTarget=True` condition's `lastTransitionTime`, else
/// `deletionTimestamp - gracePeriod`, else `creationTimestamp`; `now` only
/// when none is set (see [`persisted_finish_time`]).
#[must_use]
pub fn pod_finish_time(pod: &Pod, now: Time) -> Time {
    persisted_finish_time(pod).unwrap_or(now)
}

/// [`pod_finish_time`] without the `now` fallback: `None` when the pod
/// carries no supported timestamp at all.
#[must_use]
pub fn persisted_finish_time(pod: &Pod) -> Option<Time> {
    if let Some(t) = containers_finish_time(pod) {
        return Some(t);
    }
    let cond = |ty: &str, status: &str| {
        pod.status
            .conditions
            .iter()
            .find(|c| c.type_ == ty && c.status == status)
            .map(|c| c.last_transition_time)
            .filter(|t| !t.is_zero())
    };
    if let Some(t) = cond("Ready", "False").or_else(|| cond("DisruptionTarget", "True")) {
        return Some(t);
    }
    if let Some(d) = pod.metadata.deletion_timestamp.filter(|t| !t.is_zero()) {
        let grace = pod.metadata.deletion_grace_period_seconds.unwrap_or(0);
        return Some(time_add_secs(d, grace.saturating_neg()));
    }
    let created = pod.metadata.creation_timestamp;
    (!created.is_zero()).then_some(created)
}

/// Per Job, the FIRST observation (wall clock) of each failed pod that
/// carries no persisted finish timestamp at all
/// ([`persisted_finish_time`] is `None`): its backoff runs from there
/// instead of restarting at every wake-up. Pruned to the currently failed
/// timestamp-less pods on every sync and dropped with the Job, so memory
/// stays bounded by such pods.
#[derive(Debug, Default)]
struct FirstSeen(Mutex<HashMap<ObjectKey, HashMap<String, Time>>>);

impl FirstSeen {
    fn with<R>(&self, f: impl FnOnce(&mut HashMap<ObjectKey, HashMap<String, Time>>) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Records `now` for every newly observed timestamp-less failed pod of
    /// `job`, forgets every other UID, and returns the Job's current map.
    fn observe(
        &self,
        key: &ObjectKey,
        job: &Job,
        pods: &[Arc<PodObj>],
        now: Time,
    ) -> HashMap<String, Time> {
        let bare: Vec<&str> = pods
            .iter()
            .filter(|p| is_pod_failed(p, job) && persisted_finish_time(p).is_none())
            .map(|p| p.metadata.uid.as_str())
            .collect();
        self.with(|m| {
            if bare.is_empty() {
                m.remove(key);
                return HashMap::new();
            }
            let seen = m.entry(key.clone()).or_default();
            seen.retain(|uid, _| bare.contains(&uid.as_str()));
            for uid in bare {
                seen.entry(uid.to_owned()).or_insert(now);
            }
            seen.clone()
        })
    }

    fn forget(&self, key: &ObjectKey) {
        self.with(|m| m.remove(key));
    }
}

/// `pod`'s finish time: persisted, else its first observation in `seen`
/// ([`FirstSeen`]), else `now`.
fn finish_time_seen(pod: &Pod, seen: &HashMap<String, Time>, now: Time) -> Time {
    persisted_finish_time(pod)
        .or_else(|| seen.get(&pod.metadata.uid).copied())
        .unwrap_or(now)
}

/// Upstream `getIndexAbsoluteFailureCount`: counted + `Ignore`d failures.
fn index_absolute_failures(pod: &Pod) -> u32 {
    index_failure_count(pod).saturating_add(index_ignored_failure_count(pod))
}

/// Upstream `getRemainingTimePerIndex` (`backoffLimitPerIndex`): the
/// remaining backoff of the index whose last failed pod is `pod` — 10s
/// doubling per ABSOLUTE failure (counted + `Ignore`d, this one included),
/// capped at 600s, measured from the pod's PERSISTED finish time
/// ([`pod_finish_time`]), so a restart never restarts an already elapsed
/// wait (only a pod with no timestamp at all falls back to the
/// controller's first observation, [`FirstSeen`]).
#[must_use]
pub fn index_backoff_remaining(pod: &Pod, now: Time) -> Duration {
    index_backoff_since(pod, pod_finish_time(pod, now), now)
}

/// [`index_backoff_remaining`] measured from an explicit `finished`.
fn index_backoff_since(pod: &Pod, finished: Time, now: Time) -> Duration {
    let failures = index_absolute_failures(pod).saturating_add(1);
    failure_backoff(failures).saturating_sub(until(finished, now))
}

/// Read-your-writes overlay: the last Job this controller persisted per
/// key. A sync whose cached Job is numerically OLDER (same UID) than our
/// own write uses the write instead. Otherwise a finished pod whose
/// finalizer removal is in flight would be in neither the stale status
/// nor the classifiable set, and a replacement would be created and then
/// killed (and counted) by the next fresh sync. An entry is dropped as soon
/// as the cache catches up (or the Job is gone, or the term resets), so
/// memory is bounded by Jobs with unobserved writes.
#[derive(Clone, Debug, Default)]
struct OwnWrites(Arc<Mutex<HashMap<ObjectKey, Arc<JobObj>>>>);

impl OwnWrites {
    fn with<R>(&self, f: impl FnOnce(&mut HashMap<ObjectKey, Arc<JobObj>>) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn record(&self, job: &JobObj) {
        let key = ObjectKey::namespaced(&job.metadata.namespace, &job.metadata.name);
        self.with(|m| m.insert(key, Arc::new(job.clone())));
    }

    /// `cached`, unless our own write for `key` is strictly newer.
    fn freshest(&self, key: &ObjectKey, cached: Arc<JobObj>) -> Arc<JobObj> {
        self.with(|m| match m.get(key) {
            Some(own)
                if own.metadata.uid == cached.metadata.uid
                    && is_stale_rv(
                        &cached.metadata.resource_version,
                        &own.metadata.resource_version,
                    ) =>
            {
                Arc::clone(own)
            }
            Some(_) => {
                m.remove(key);
                cached
            }
            None => cached,
        })
    }

    fn forget(&self, key: &ObjectKey) {
        self.with(|m| m.remove(key));
    }

    fn clear(&self) {
        self.with(HashMap::clear);
    }
}

fn job_key_of(pod: &Pod) -> Option<ObjectKey> {
    controller_ref(&pod.metadata)
        .filter(|r| r.kind == "Job")
        .map(|r| ObjectKey::namespaced(&pod.metadata.namespace, &r.name))
}

fn observe_finalizer(finalizers: &FinalizerExpectations, event: &InformerEvent<PodObj>) {
    let pod = event.object();
    let deleted = matches!(event, InformerEvent::Deleted(_));
    // A release drops the controller ref in the SAME write as the
    // finalizer: the expectation is keyed by the PREVIOUS owner.
    let released = || match event {
        InformerEvent::Modified { old, .. } => job_key_of(old),
        _ => None,
    };
    let Some(key) = job_key_of(pod).or_else(released) else {
        return;
    };
    if deleted || !has_tracking_finalizer(pod) {
        finalizers.observed(&key, &pod.metadata.uid);
    }
}

/// The orphan-pod cleanup key of pod `ns/name`.
#[must_use]
pub fn orphan_pod_key(ns: &str, name: &str) -> ObjectKey {
    ObjectKey::namespaced(ns, format!("{ORPHAN_POD_KEY_PREFIX}{name}"))
}

fn map_pod_event(
    lister: &Lister<JobObj>,
    expectations: &ControllerExpectations<ObjectKey>,
    deletions: &DeletionTracker,
    finalizers: &FinalizerExpectations,
    event: &InformerEvent<PodObj>,
) -> Vec<ObjectKey> {
    observe_finalizer(finalizers, event);
    let obj = event.object();
    let owner = owner_key(lister, &obj.metadata);
    match (event, &owner) {
        (InformerEvent::Added(p), Some(k)) if p.metadata.deletion_timestamp.is_none() => {
            expectations.creation_observed(k);
        }
        (InformerEvent::Added(p) | InformerEvent::Deleted(p), Some(k)) => {
            deletions.observe(expectations, k, &p.metadata.uid);
        }
        (InformerEvent::Modified { old, new }, Some(k))
            if new.metadata.deletion_timestamp.is_some()
                && old.metadata.deletion_timestamp.is_none() =>
        {
            deletions.observe(expectations, k, &new.metadata.uid);
        }
        _ => {}
    }
    let mut keys = child_event_keys(lister, event, |j: &Job| j.spec.selector.as_deref());
    // A tracked pod NOT controlled by a live (cached, same-UID) Job — its
    // controller ref stripped by orphan propagation, or pointing at a
    // deleted Job UID even under a same-name replacement (possibly managed
    // elsewhere) — is queued by POD identity (upstream `enqueueOrphanPod`).
    if owner.is_none()
        && !matches!(event, InformerEvent::Deleted(_))
        && has_tracking_finalizer(obj)
        && controller_ref(&obj.metadata).is_none_or(|r| r.kind == "Job")
    {
        keys.push(orphan_pod_key(&obj.metadata.namespace, &obj.metadata.name));
    }
    keys
}

/// `true` for a controller ref to a `batch/v1` `Job` — never a same-kind
/// controller of another group (e.g. `example.com/v1, Kind=Job`), whose
/// pods this controller must not touch.
fn is_batch_job_ref(r: &OwnerReference) -> bool {
    r.kind == "Job" && r.api_version == "batch/v1"
}

/// Upstream `isJobFinished` for orphan cleanup: a terminal condition.
fn owner_still_tracks(job: &Job) -> bool {
    !is_finished(job)
}

/// The per-pod live ownership check of every orphan cleanup path
/// (upstream `syncOrphanPod`): the LIVE Job of the pod's controller-ref
/// name still owns the pod — same UID as the pod's controller ref, and
/// either managed by another controller or unfinished and not being
/// deleted (its own sync handles the pod then).
#[must_use]
pub fn live_job_keeps(live: Option<&Job>, controller_uid: &str) -> bool {
    live.is_some_and(|j| {
        j.metadata.uid == controller_uid
            && (is_externally_managed(j)
                || (j.metadata.deletion_timestamp.is_none() && owner_still_tracks(j)))
    })
}

/// Classifies the newly finished tracked pods (upstream
/// `trackJobStatusAndRemoveFinalizers`' pod loop): at most `cap` (the
/// status-write batch is [`MAX_UNCOUNTED_PODS`]) recorded per call
/// (`truncated` then), `delayed` pods (upstream `canRemoveFinalizer`)
/// skipped.
#[allow(clippy::too_many_arguments)]
fn classify(
    cap: usize,
    job: &Job,
    pods: &[Arc<PodObj>],
    uncounted: &UncountedTerminatedPods,
    removing: &HashSet<String>,
    delayed: &HashSet<String>,
    completed: &IndexSet,
    failed_idx: &IndexSet,
) -> Finished {
    let mut out = Finished::default();
    let known: HashSet<&str> = uncounted
        .succeeded
        .iter()
        .chain(uncounted.failed.iter())
        .map(String::as_str)
        .collect();
    let indexed = is_indexed(job);
    let suspended = job.spec.suspend.unwrap_or(false);
    let fail_target = condition_true(&job.status, FAILURE_TARGET);
    let success_met = condition_true(&job.status, SUCCESS_CRITERIA_MET);
    let per_index = job.spec.backoff_limit_per_index;
    let mut new_completed: BTreeSet<u32> = BTreeSet::new();
    for pod in pods
        .iter()
        .filter(|p| has_tracking_finalizer(p) && !removing.contains(&p.metadata.uid))
    {
        let uid = pod.metadata.uid.clone();
        if known.contains(uid.as_str()) {
            continue;
        }
        // Upstream `MaxUncountedPods`: bounded status growth AND bounded
        // finalizer removals per sync — every distinct UID whose finalizer
        // goes this sync counts (recorded or finalize-only: a Job with
        // thousands of `Ignore`d failures drains in batches too). An
        // Indexed success is both a new index and a finalize-only UID.
        let recorded = known.len() + out.succeeded.len() + out.failed.len() + out.new_indexes.len();
        let removals =
            known.len() + out.succeeded.len() + out.failed.len() + out.finalize_only.len();
        if recorded.max(removals) >= cap {
            out.truncated = true;
            break;
        }
        if pod.status.phase == phase::SUCCEEDED {
            out.successes += 1;
            if indexed {
                if let Some(ix) = valid_index(job, pod) {
                    if !completed.contains(ix) && new_completed.insert(ix) {
                        out.new_indexes.push(ix);
                    }
                }
                out.finalize_only.push(uid);
            } else {
                out.succeeded.push(uid);
            }
            continue;
        }
        // Controller-initiated deletions drop the finalizer first; a
        // pod deleted while suspended is never a failure either (a
        // suspended `backoffLimit: 0` Job must not fail).
        if pod.metadata.deletion_timestamp.is_some() && suspended {
            out.finalize_only.push(uid);
            continue;
        }
        if !(is_pod_failed(pod, job) || fail_target) {
            // Upstream: once the Job succeeded, the remaining pods are
            // only finalized (never counted).
            if success_met {
                out.finalize_only.push(uid);
            }
            continue;
        }
        // Upstream `canRemoveFinalizer`: the last failed pod of a
        // retryable index keeps its finalizer (and is not counted yet)
        // until the replacement carrying its failure count exists.
        if delayed.contains(&uid) {
            continue;
        }
        let ix = valid_index(job, pod);
        if indexed && ix.is_none() {
            out.finalize_only.push(uid);
            continue;
        }
        let action = policy_action(job, pod);
        if action != Some("Ignore") {
            out.failures += 1;
        }
        match action {
            Some("Ignore") => out.finalize_only.push(uid),
            // A persisted `SuccessCriteriaMet` is final: a late
            // `FailJob` match is an ordinary failure.
            Some("FailJob") if !success_met => {
                out.fail_job = true;
                out.failed.push(uid);
            }
            Some("FailIndex") if per_index.is_some() => {
                if let Some(i) = ix.filter(|i| !failed_idx.contains(*i)) {
                    out.failed_indexes.push(i);
                }
                out.failed.push(uid);
            }
            _ => {
                if let (Some(limit), Some(i)) = (per_index, ix) {
                    let count = index_failure_count(pod).saturating_add(1);
                    if i64::from(count) > i64::from(limit) && !failed_idx.contains(i) {
                        out.failed_indexes.push(i);
                    }
                }
                out.failed.push(uid);
            }
        }
    }
    out
}

/// Secondary index mapping `namespace/job-name` -> Pods carrying the Job
/// tracking finalizer with a `batch/Job` controllerRef, so orphan finalizer
/// sweeps avoid scanning every Pod in the namespace on every Job sync.
const JOB_TRACKED_POD_OWNER_NAME_INDEX: &str = "rk-job-tracked-owner-name";

impl<C, S> JobController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the reconciler over shared informers.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        inf: &JobInformers,
        expectations: ControllerExpectations<ObjectKey>,
    ) -> Self {
        crate::util::ensure_owner_uid_index(&inf.pods);
        if let Ok(def) =
            rk_informer::IndexDef::new(JOB_TRACKED_POD_OWNER_NAME_INDEX, |pod: &PodObj, out| {
                if has_tracking_finalizer(pod) {
                    if let Some(cref) = controller_ref(&pod.metadata) {
                        if is_batch_job_ref(cref) {
                            out.push(format!("{}/{}", pod.metadata.namespace, cref.name));
                        }
                    }
                }
            })
        {
            drop(inf.pods.add_index(def));
        }
        let timer = DeadlineTimer::new(ctx.clock.clone());
        Self {
            ctx,
            job_lister: inf.jobs.lister(),
            pod_lister: inf.pods.lister(),
            expectations,
            deletions: DeletionTracker::default(),
            finalizers: FinalizerExpectations::default(),
            own_writes: OwnWrites::default(),
            backoff: PodBackoff::default(),
            first_seen: FirstSeen::default(),
            timer,
        }
    }

    /// Shared handle on the in-flight tracking-finalizer removals
    /// (diagnostics and tests).
    #[must_use]
    pub fn finalizer_expectations(&self) -> FinalizerExpectations {
        self.finalizers.clone()
    }

    /// Hook run at the start of every leadership term.
    pub fn term_reset_hook(&self) -> impl Fn() + Send + Sync + 'static {
        let expectations = self.expectations.clone();
        let deletions = self.deletions.clone();
        let finalizers = self.finalizers.clone();
        let own_writes = self.own_writes.clone();
        move || {
            expectations.clear();
            deletions.clear();
            finalizers.clear();
            own_writes.clear();
        }
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &JobInformers,
    ) -> Result<Arc<Controller<ObjectKey, Self>>, ControllerError> {
        let (lister, expectations, deletions, finalizers) = (
            self.job_lister.clone(),
            self.expectations.clone(),
            self.deletions.clone(),
            self.finalizers.clone(),
        );
        let timer = self.timer.clone();
        let ctrl = Arc::new(Controller::new(self, config)?);
        ctrl.watch_informer_keys(&inf.jobs);
        ctrl.watch_informer_many(&inf.pods, move |ev| {
            map_pod_event(&lister, &expectations, &deletions, &finalizers, ev)
        });
        let weak: Weak<Controller<ObjectKey, Self>> = Arc::downgrade(&ctrl);
        timer.spawn(move |k| {
            if let Some(c) = weak.upgrade() {
                c.enqueue(k);
            }
        });
        Ok(ctrl)
    }

    /// Forgets every piece of per-Job state.
    fn forget(&self, key: &ObjectKey) {
        self.expectations.delete_expectations(key);
        self.deletions.forget(key);
        self.timer.forget(key);
        self.own_writes.forget(key);
        self.backoff.forget(key);
        self.first_seen.forget(key);
    }

    /// Removes the tracking finalizer, recording the expectation BEFORE the
    /// write (the informer may observe it before the call returns).
    async fn remove_finalizer(&self, key: &ObjectKey, pod: &PodObj) -> Result<(), ControllerError> {
        self.finalizers.expect(key, &pod.metadata.uid);
        match patch_finalizers::<S, Pod>(
            &self.ctx.sink,
            &self.ctx.request,
            &pod.metadata,
            JOB_TRACKING_FINALIZER,
            false,
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(e) => {
                self.finalizers.observed(key, &pod.metadata.uid);
                if is_not_found(&e) { Ok(()) } else { Err(e) }
            }
        }
    }

    /// Live (quorum) read of Job `ns/name`; `None` when it does not exist.
    async fn live_job(&self, ns: &str, name: &str) -> Result<Option<JobObj>, ControllerError> {
        let live: Result<JobObj, ControllerError> = self
            .ctx
            .client
            .get_typed(
                &self.ctx.request,
                NamespaceScope::namespaced(ns.to_owned()),
                name,
                &GetOptions::default(),
            )
            .await
            .map_err(client_err);
        match live {
            Ok(job) => Ok(Some(job)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Bulk orphan cleanup: tracked pods controlled by a Job named `key`
    /// whose UID is NOT the cached `cached_uid` (`None`: every UID — the
    /// Job is gone from the cache or being deleted) are CANDIDATES only.
    /// Each one goes through the same per-pod live ownership check as
    /// [`Self::sync_orphan_pod`] ([`live_job_keeps`] over a live `GET` of
    /// the Job by name): a pod of a same-name replacement Job the Job
    /// informer has not delivered yet (possibly managed elsewhere) keeps
    /// its tracking finalizer. Removals spend the sync's shared `budget`
    /// (the rest drains on the requeue); a removal still in flight
    /// (`removing`, read BEFORE `pods` was listed) is never re-issued from
    /// the stale cache.
    async fn release_orphans(
        &self,
        key: &ObjectKey,
        pods: &[Arc<PodObj>],
        removing: &HashSet<String>,
        cached_uid: Option<&str>,
        budget: &mut FinalizerBudget,
    ) -> Result<(), ControllerError> {
        let candidates: Vec<&Arc<PodObj>> = pods
            .iter()
            .filter(|pod| {
                has_tracking_finalizer(pod)
                    && !removing.contains(&pod.metadata.uid)
                    && controller_ref(&pod.metadata).is_some_and(|r| {
                        is_batch_job_ref(r)
                            && r.name == key.name()
                            && cached_uid.is_none_or(|u| u != r.uid)
                    })
            })
            .collect();
        if candidates.is_empty() {
            return Ok(());
        }
        let live = self.live_job(key.namespace(), key.name()).await?;
        for pod in candidates {
            let keeps = controller_ref(&pod.metadata)
                .is_some_and(|r| live_job_keeps(live.as_ref().map(|j| &j.0), &r.uid));
            if !keeps {
                if !budget.take() {
                    break;
                }
                self.remove_finalizer(key, pod).await?;
            }
        }
        Ok(())
    }

    /// Upstream `syncOrphanPod`: removes the tracking finalizer of pod
    /// `ns/name` unless a LIVE read shows it is still controlled by an
    /// unfinished Job of the same UID (or by a Job another controller
    /// manages, or by a non-Job controller). The update is
    /// `resourceVersion`-checked; a conflict is retried.
    async fn sync_orphan_pod(
        &self,
        ns: &str,
        name: &str,
    ) -> Result<ReconcileAction, ControllerError> {
        let Some(pod) = self.pod_lister.get(ns, name) else {
            return Ok(ReconcileAction::Done);
        };
        if !has_tracking_finalizer(&pod) {
            return Ok(ReconcileAction::Done);
        }
        if let Some(cref) = controller_ref(&pod.metadata) {
            if !is_batch_job_ref(cref) {
                return Ok(ReconcileAction::Done);
            }
            let live = self.live_job(ns, &cref.name).await?;
            if live_job_keeps(live.as_ref().map(|j| &j.0), &cref.uid) {
                return Ok(ReconcileAction::Done);
            }
        }
        match patch_finalizers::<S, Pod>(
            &self.ctx.sink,
            &self.ctx.request,
            &pod.metadata,
            JOB_TRACKING_FINALIZER,
            false,
        )
        .await
        {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if is_not_found(&e) => Ok(ReconcileAction::Done),
            Err(e) => Err(e),
        }
    }

    /// Writes `status` over `job`; an unchanged status returns the same
    /// shared handle (no deep clone).
    async fn write_status(
        &self,
        job: &Arc<JobObj>,
        status: JobStatus,
    ) -> Result<Arc<JobObj>, ControllerError> {
        if status == job.status {
            return Ok(Arc::clone(job));
        }
        let bytes = status_diff_patch_bytes(&job.metadata, &job.status, &status, None)?;
        let written: JobObj = send_status_patch::<S, Job>(
            &self.ctx.sink,
            &self.ctx.request,
            &job.metadata,
            bytes,
            || {
                let mut updated = (**job).clone();
                updated.status = status;
                updated
            },
        )
        .await?;
        self.own_writes.record(&written);
        Ok(Arc::new(written))
    }

    /// Upstream `trackJobStatusAndRemoveFinalizers`: record newly finished
    /// pods (persisted: `uncountedTerminatedPods`, Indexed
    /// `completedIndexes` / `failedIndexes`, `FailureTarget`), THEN drop
    /// their finalizers, then move them into the counters. Returns the
    /// persisted Job, the desired status (not yet written), the classified
    /// batch (`FailJob` match, backoff deltas) and — when the batch was
    /// truncated at [`MAX_UNCOUNTED_PODS`] — the classification of the
    /// FULL snapshot, which termination criteria are evaluated over.
    /// Removals spend the sync's shared `budget`: the batch is capped at
    /// what is left of it, and a pending removal it cannot cover stays in
    /// `uncountedTerminatedPods` for the next sync.
    async fn track(
        &self,
        key: &ObjectKey,
        job: Arc<JobObj>,
        pods: &[Arc<PodObj>],
        removing: &HashSet<String>,
        delayed: &HashSet<String>,
        budget: &mut FinalizerBudget,
    ) -> Result<(Arc<JobObj>, JobStatus, Finished, Option<Finished>), ControllerError> {
        let mut st = job.status.clone();
        let mut uncounted = st
            .uncounted_terminated_pods
            .as_deref()
            .cloned()
            .unwrap_or_default();
        let indexed = is_indexed(&job);
        let bound = completions_bound(&job);
        let mut completed = IndexSet::parse(&st.completed_indexes, bound);
        let mut failed_idx = IndexSet::parse(st.failed_indexes.as_deref().unwrap_or(""), bound);
        let fin = classify(
            MAX_UNCOUNTED_PODS.min(budget.remaining),
            &job,
            pods,
            &uncounted,
            removing,
            delayed,
            &completed,
            &failed_idx,
        );
        // Status writes are batched; the termination decision is not.
        let full = fin.truncated.then(|| {
            classify(
                usize::MAX,
                &job,
                pods,
                &uncounted,
                removing,
                delayed,
                &completed,
                &failed_idx,
            )
        });
        let now = self.ctx.now();
        let mut job = job;
        let new_records = !fin.succeeded.is_empty()
            || !fin.failed.is_empty()
            || !fin.new_indexes.is_empty()
            || !fin.failed_indexes.is_empty();
        if new_records {
            uncounted.succeeded.extend(fin.succeeded.iter().cloned());
            uncounted.failed.extend(fin.failed.iter().cloned());
            st.uncounted_terminated_pods = Some(Box::new(uncounted.clone()));
            for &ix in &fin.new_indexes {
                completed.insert(ix);
            }
            for &ix in &fin.failed_indexes {
                failed_idx.insert(ix);
            }
            if indexed {
                st.completed_indexes = completed.format();
                st.succeeded = i32::try_from(completed.total()).unwrap_or(i32::MAX);
            }
            if job.spec.backoff_limit_per_index.is_some() {
                st.failed_indexes = Some(failed_idx.format());
            }
            if fin.fail_job {
                set_job_condition(
                    &mut st,
                    FAILURE_TARGET,
                    "True",
                    REASON_POD_FAILURE_POLICY,
                    "Container failed with an exit code / pod condition matching a FailJob rule",
                    now,
                );
            }
            // Persist BEFORE any finalizer goes: a lost leadership or a
            // status conflict can never re-run a completed index or lose a
            // finished pod.
            job = self.write_status(&job, st.clone()).await?;
        }
        let pending: HashSet<&str> = uncounted
            .succeeded
            .iter()
            .chain(uncounted.failed.iter())
            .chain(fin.finalize_only.iter())
            .map(String::as_str)
            .collect();
        let mut finalized: HashSet<String> = HashSet::new();
        for pod in pods
            .iter()
            .filter(|p| pending.contains(p.metadata.uid.as_str()))
        {
            // A removal already in flight counts as done (upstream
            // `uidsWithFinalizer` excludes expected removals). One the
            // budget cannot cover is NOT finalized: it stays uncounted.
            if has_tracking_finalizer(pod) && !removing.contains(&pod.metadata.uid) {
                if !budget.take() {
                    continue;
                }
                self.remove_finalizer(key, pod).await?;
            }
            finalized.insert(pod.metadata.uid.clone());
        }
        // Uncounted pods no longer in the cache are finalized too.
        let present: HashSet<&str> = pods.iter().map(|p| p.metadata.uid.as_str()).collect();
        let done = |uid: &String| finalized.contains(uid) || !present.contains(uid.as_str());
        for uid in uncounted.succeeded.iter().filter(|u| done(u)) {
            if indexed {
                // Legacy entries (pre interval tracking): best effort.
                if let Some(ix) = pods
                    .iter()
                    .find(|p| p.metadata.uid == *uid)
                    .and_then(|p| valid_index(&job, p))
                {
                    completed.insert(ix);
                }
            } else {
                st.succeeded = st.succeeded.saturating_add(1);
            }
        }
        let failed_done = uncounted.failed.iter().filter(|u| done(u)).count();
        st.failed = st
            .failed
            .saturating_add(i32::try_from(failed_done).unwrap_or(i32::MAX));
        uncounted.succeeded.retain(|u| !done(u));
        uncounted.failed.retain(|u| !done(u));
        if indexed {
            // Also trims indexes above an elastic `completions` shrink.
            st.completed_indexes = completed.format();
            st.succeeded = i32::try_from(completed.total()).unwrap_or(i32::MAX);
        }
        if job.spec.backoff_limit_per_index.is_some() {
            st.failed_indexes = Some(failed_idx.format());
        }
        st.uncounted_terminated_pods = Some(Box::new(uncounted));
        Ok((job, st, fin, full))
    }

    /// The termination decision. `new_failures`: newly observed counted
    /// failures not in `job`'s status (failed pods whose finalizer removal
    /// is delayed until their replacement exists) — they count toward the
    /// global `backoffLimit` BEFORE any replacement is planned (upstream
    /// `jobCtx.failed` includes every new non-ignored failed pod).
    fn outcome(
        &self,
        job: &Job,
        active: &[Arc<PodObj>],
        fail_job: bool,
        new_failures: usize,
    ) -> Option<Outcome> {
        let st = &job.status;
        let cond = |ty: &str| {
            st.conditions
                .iter()
                .find(|c| c.type_ == ty && c.status == "True")
        };
        if fail_job || cond(FAILURE_TARGET).is_some() {
            let (reason, msg) = cond(FAILURE_TARGET)
                .map_or((REASON_POD_FAILURE_POLICY, String::new()), |c| {
                    (reason_static(&c.reason), c.message.clone())
                });
            return Some(Outcome::Fail(reason, msg));
        }
        if let Some(c) = cond(SUCCESS_CRITERIA_MET) {
            return Some(Outcome::Succeed(
                reason_static(&c.reason),
                c.message.clone(),
            ));
        }
        let bound = completions_bound(job);
        let completed = IndexSet::parse(&st.completed_indexes, bound);
        let failed_idx = IndexSet::parse(st.failed_indexes.as_deref().unwrap_or(""), bound);
        // A fresh decision, upstream precedence: backoff limit, deadline,
        // max failed indexes, exhausted failed indexes, THEN success
        // policy and completions.
        if self.backoff_exceeded(job, active, new_failures) {
            return Some(Outcome::Fail(
                REASON_BACKOFF_LIMIT,
                "Job has reached the specified backoff limit".to_owned(),
            ));
        }
        if !job.spec.suspend.unwrap_or(false) {
            if let (Some(ads), Some(start)) = (job.spec.active_deadline_seconds, st.start_time) {
                if time_add_secs(start, ads) <= self.ctx.now() {
                    return Some(Outcome::Fail(
                        REASON_DEADLINE,
                        "Job was active longer than specified deadline".to_owned(),
                    ));
                }
            }
        }
        if job.spec.backoff_limit_per_index.is_some() {
            if let Some(max) = job.spec.max_failed_indexes {
                if failed_idx.total() > u64::try_from(max.max(0)).unwrap_or(0) {
                    return Some(Outcome::Fail(
                        REASON_MAX_FAILED_INDEXES,
                        "Job has exceeded the specified maximal number of failed indexes"
                            .to_owned(),
                    ));
                }
            }
        }
        if is_indexed(job) {
            let done = completed.total();
            if !failed_idx.is_empty() && done + failed_idx.total() >= u64::from(bound) {
                return Some(Outcome::Fail(
                    REASON_FAILED_INDEXES,
                    "Job has failed indexes".to_owned(),
                ));
            }
            if let Some(idx) = success_policy_match(job, &completed) {
                return Some(Outcome::Succeed(
                    REASON_SUCCESS_POLICY,
                    format!("Matched rules at index {idx}"),
                ));
            }
            if done >= u64::from(bound) {
                return Some(completions_reached());
            }
            return None;
        }
        let succeeded = effective_succeeded(job);
        let done = match job.spec.completions {
            Some(c) => succeeded >= c,
            None => succeeded > 0 && active.is_empty(),
        };
        done.then(completions_reached)
    }

    /// Upstream `exceedsBackoffLimit || pastBackoffLimitOnFailure`. With
    /// `backoffLimitPerIndex` the API defaults `backoffLimit` to "none", so
    /// only an EXPLICIT one is enforced there.
    fn backoff_exceeded(&self, job: &Job, active: &[Arc<PodObj>], new_failures: usize) -> bool {
        let st = &job.status;
        let limit = match job.spec.backoff_limit {
            Some(l) => l,
            None if job.spec.backoff_limit_per_index.is_some() => return false,
            None => DEFAULT_BACKOFF_LIMIT,
        };
        let pending_failed = st
            .uncounted_terminated_pods
            .as_deref()
            .map_or(0, |u| u.failed.len());
        let failed = i64::from(st.failed)
            + i64::try_from(pending_failed).unwrap_or(0)
            + i64::try_from(new_failures).unwrap_or(0);
        let on_failure_restarts =
            (job.spec.template.spec.restart_policy == "OnFailure").then(|| {
                active
                    .iter()
                    .flat_map(|p| {
                        p.status
                            .init_container_statuses
                            .iter()
                            .chain(p.status.container_statuses.iter())
                    })
                    .map(|c| i64::from(c.restart_count))
                    .sum::<i64>()
            });
        let restarts_exceeded = on_failure_restarts.is_some_and(|r| {
            if limit == 0 {
                r > 0
            } else {
                r >= i64::from(limit)
            }
        });
        failed > i64::from(limit) || restarts_exceeded
    }

    async fn create_pod(
        &self,
        job: &Job,
        index: Option<u32>,
        failures: Option<(u32, u32)>,
    ) -> Result<bool, ControllerError> {
        let name = &job.metadata.name;
        let generate = index.map_or_else(
            || format!("{name}-"),
            |i| pod_generate_name_with_index(name, i),
        );
        let mut pod = pod_from_template(
            &job.spec.template,
            &job.metadata.namespace,
            generate,
            new_controller_ref(job),
        );
        // Upstream `manageJob` creates the Pod from the PREPARED template:
        // the API server's Job strategy already generated the selector and
        // the matching template labels (or, with `manualSelector: true`,
        // validated the user's own, which may deliberately keep a previous
        // Job's `controller-uid`). Those labels are never rewritten here.
        // Only a Job stored without a selector (one that never passed the
        // API server's defaulting, see [`effective_selector`]) gets the
        // labels that default selector matches — and then only where the
        // template does not set them.
        if job.spec.selector.is_none() {
            let labels = pod.metadata.labels.get_or_insert_with(BTreeMap::new);
            for (k, v) in [
                (CONTROLLER_UID_LABEL, job.metadata.uid.as_str()),
                ("controller-uid", job.metadata.uid.as_str()),
                (JOB_NAME_LABEL, name.as_str()),
                ("job-name", name.as_str()),
            ] {
                labels.entry(k.to_owned()).or_insert_with(|| v.to_owned());
            }
        }
        if let Some(i) = index {
            pod.metadata
                .labels
                .get_or_insert_with(BTreeMap::new)
                .insert(JOB_COMPLETION_INDEX.to_owned(), i.to_string());
            let ann = pod.metadata.annotations.get_or_insert_with(BTreeMap::new);
            ann.insert(JOB_COMPLETION_INDEX.to_owned(), i.to_string());
            if let Some((f, ignored)) = failures {
                ann.insert(JOB_INDEX_FAILURE_COUNT.to_owned(), f.to_string());
                if ignored > 0 {
                    ann.insert(
                        JOB_INDEX_IGNORED_FAILURE_COUNT.to_owned(),
                        ignored.to_string(),
                    );
                }
            }
            pod.spec.hostname = format!("{name}-{i}");
            add_index_env(&mut pod);
        }
        // Upstream `appendJobCompletionFinalizerIfNotFound`.
        if !pod
            .metadata
            .finalizers
            .iter()
            .any(|f| f == JOB_TRACKING_FINALIZER)
        {
            pod.metadata
                .finalizers
                .push(JOB_TRACKING_FINALIZER.to_owned());
        }
        match self
            .ctx
            .sink
            .create_typed(&self.ctx.request, &pod, &CreateOptions::default())
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if is_namespace_terminating(&e) || is_already_exists(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn delete_pods(
        &self,
        key: &ObjectKey,
        victims: &[Arc<PodObj>],
    ) -> Result<(), ControllerError> {
        if victims.is_empty() {
            return Ok(());
        }
        self.deletions.expect(
            &self.expectations,
            key,
            victims.iter().map(|p| p.metadata.uid.clone()),
        );
        let mut first_err = None;
        crate::replicaset::run_bounded(
            victims.iter().map(|pod| async move {
                let opts = DeleteOptions {
                    preconditions: Some(Box::new(Preconditions {
                        uid: Some(pod.metadata.uid.clone()),
                        resource_version: None,
                    })),
                    ..DeleteOptions::default()
                };
                let res = self
                    .ctx
                    .sink
                    .delete_typed::<PodObj>(
                        &self.ctx.request,
                        NamespaceScope::namespaced(pod.metadata.namespace.clone()),
                        &pod.metadata.name,
                        &opts,
                    )
                    .await;
                (pod, res)
            }),
            crate::replicaset::MAX_CONCURRENT_BATCH_OPS,
            |(pod, res)| {
                if let Err(e) = res {
                    self.deletions
                        .observe(&self.expectations, key, &pod.metadata.uid);
                    if !is_not_found(&e) && first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            },
        )
        .await;
        first_err.map_or(Ok(()), Err)
    }

    async fn create_pods(
        &self,
        key: &ObjectKey,
        job: &Job,
        delayed: &BTreeMap<u32, Arc<PodObj>>,
        indexes: Vec<Option<u32>>,
    ) -> Result<(), ControllerError> {
        let n = indexes.len().min(MAX_POD_CREATE_BURST);
        if n == 0 {
            return Ok(());
        }
        let failures = job
            .spec
            .backoff_limit_per_index
            .is_some()
            .then(|| index_failures(job, delayed, &indexes));
        self.expectations.expect_creations(key.clone(), n);
        let mut it = indexes.into_iter();
        let (ok, err) = slow_start_batch(n, 1, || {
            let ix = it.next().flatten();
            let f = failures
                .as_ref()
                .map(|m| ix.and_then(|i| m.get(&i).copied()).unwrap_or((0, 0)));
            async move { self.create_pod(job, ix, f).await }
        })
        .await;
        for _ in ok..n {
            self.expectations.creation_observed(key);
        }
        err.map_or(Ok(()), Err)
    }

    /// Upstream `manageJob` for both completion modes.
    fn plan(&self, job: &Job, active: &[Arc<PodObj>], pods: &[Arc<PodObj>]) -> Plan {
        let parallelism = usize::try_from(job.spec.parallelism.unwrap_or(1).max(0)).unwrap_or(0);
        let replace_failed_only = only_replace_failed(job);
        let terminating: Vec<&Arc<PodObj>> = if replace_failed_only {
            pods.iter().filter(|p| is_terminating(p)).collect()
        } else {
            Vec::new()
        };
        let mut plan = Plan::default();
        if !is_indexed(job) {
            let succeeded = usize::try_from(effective_succeeded(job).max(0)).unwrap_or(0);
            let want = match job.spec.completions {
                None if succeeded > 0 => active.len(),
                None => parallelism,
                Some(c) => parallelism.min(
                    usize::try_from(c.max(0))
                        .unwrap_or(0)
                        .saturating_sub(succeeded),
                ),
            };
            if active.len() > want {
                plan.scale_down = active_pods_for_removal(active, active.len() - want);
                return plan;
            }
            let held = active.len().saturating_add(terminating.len());
            let n = want.saturating_sub(held).min(MAX_POD_CREATE_BURST);
            plan.creates = vec![None; n];
            return plan;
        }
        let bound = completions_bound(job);
        let completed = IndexSet::parse(&job.status.completed_indexes, bound);
        let failed_idx = IndexSet::parse(job.status.failed_indexes.as_deref().unwrap_or(""), bound);
        let mut by_index: BTreeMap<u32, Vec<Arc<PodObj>>> = BTreeMap::new();
        for p in active {
            match valid_index(job, p)
                .filter(|i| !completed.contains(*i) && !failed_idx.contains(*i))
            {
                Some(i) => by_index.entry(i).or_default().push(Arc::clone(p)),
                None => plan.deletes.push(Arc::clone(p)),
            }
        }
        // Upstream `activePodsForRemoval`: invalid (above) and duplicate
        // index pods go first — a duplicated index keeps its most advanced
        // pod by `ActivePods` — then, above `parallelism`, the remaining
        // pods ranked by the SAME `ActivePods` order (no node-crowding
        // rank), never simply the highest indexes.
        let mut left: Vec<Arc<PodObj>> = Vec::with_capacity(by_index.len());
        for pods in by_index.values() {
            let extra = active_pods_for_removal(pods, pods.len() - 1);
            for p in pods {
                if extra.iter().any(|d| Arc::ptr_eq(d, p)) {
                    plan.deletes.push(Arc::clone(p));
                } else {
                    left.push(Arc::clone(p));
                }
            }
        }
        let excess = left.len().saturating_sub(parallelism);
        if excess > 0 {
            plan.scale_down = active_pods_for_removal(&left, excess);
        }
        let kept: Vec<&Arc<PodObj>> = left
            .iter()
            .filter(|p| !plan.scale_down.iter().any(|d| Arc::ptr_eq(d, p)))
            .collect();
        let mut held: BTreeSet<u32> = kept.iter().filter_map(|p| valid_index(job, p)).collect();
        held.extend(terminating.iter().filter_map(|p| valid_index(job, p)));
        // Terminating pods (`podReplacementPolicy: Failed`) still occupy
        // `parallelism` (upstream `wantActive - active - terminating`).
        let room = parallelism
            .saturating_sub(kept.len())
            .saturating_sub(terminating.len())
            .min(MAX_POD_CREATE_BURST);
        let done = completed.union(&failed_idx);
        plan.creates = done
            .first_missing(bound, |i| held.contains(&i), room)
            .into_iter()
            .map(Some)
            .collect();
        plan
    }

    /// Terminal handling: delete active pods, set the interim condition,
    /// and the final one once every pod is finalized and none is still
    /// terminating.
    async fn finish(
        &self,
        key: &ObjectKey,
        job: &JobObj,
        pods: &[Arc<PodObj>],
        active: &[Arc<PodObj>],
        outcome: Outcome,
    ) -> Result<JobObj, ControllerError> {
        let now = self.ctx.now();
        let mut st = job.status.clone();
        match &outcome {
            Outcome::Fail(reason, msg) => {
                set_job_condition(&mut st, FAILURE_TARGET, "True", reason, msg, now);
            }
            Outcome::Succeed(reason, msg) => {
                set_job_condition(&mut st, SUCCESS_CRITERIA_MET, "True", reason, msg, now);
            }
        }
        let active: Vec<Arc<PodObj>> = active.iter().take(JOB_BURST).cloned().collect();
        self.delete_pods(key, &active).await?;
        let uncounted_empty = st
            .uncounted_terminated_pods
            .as_deref()
            .is_none_or(|u| u.succeeded.is_empty() && u.failed.is_empty());
        let all_finalized = active.is_empty()
            && uncounted_empty
            && !pods
                .iter()
                .any(|p| has_tracking_finalizer(p) || is_terminating(p));
        if all_finalized {
            match outcome {
                Outcome::Fail(reason, msg) => {
                    set_job_condition(&mut st, FAILED, "True", reason, &msg, now);
                }
                Outcome::Succeed(reason, msg) => {
                    set_job_condition(&mut st, COMPLETE, "True", reason, &msg, now);
                    st.completion_time = Some(now);
                }
            }
        }
        st.active = 0;
        Ok(self.with_status(job, st))
    }

    fn with_status(&self, job: &JobObj, st: JobStatus) -> JobObj {
        let mut out = job.clone();
        out.status = st;
        out
    }

    /// `ttlSecondsAfterFinished`: deletes the finished Job once expired.
    /// The expiry is RECOMPUTED from the live Job (its finish time and its
    /// possibly extended TTL) before deleting (`Foreground`,
    /// `resourceVersion` precondition).
    async fn ttl(&self, key: &ObjectKey, job: &JobObj) -> Result<(), ControllerError> {
        let (Some(ttl), Some(finished)) = (job.spec.ttl_seconds_after_finished, finish_time(job))
        else {
            return Ok(());
        };
        let expire = time_add_secs(finished, i64::from(ttl.max(0)));
        let now = self.ctx.now();
        if expire > now {
            self.timer.schedule_after_ref(key, until(now, expire));
            return Ok(());
        }
        let fresh: JobObj = self
            .ctx
            .client
            .get_typed(
                &self.ctx.request,
                NamespaceScope::namespaced(key.namespace().to_owned()),
                key.name(),
                &GetOptions::default(),
            )
            .await
            .map_err(client_err)?;
        if fresh.metadata.uid != job.metadata.uid || fresh.metadata.deletion_timestamp.is_some() {
            return Ok(());
        }
        let (Some(ttl), Some(finished)) =
            (fresh.spec.ttl_seconds_after_finished, finish_time(&fresh))
        else {
            return Ok(());
        };
        let expire = time_add_secs(finished, i64::from(ttl.max(0)));
        if expire > now {
            // Extended (or the finish moved): not yet.
            self.timer.schedule_after_ref(key, until(now, expire));
            return Ok(());
        }
        let opts = DeleteOptions {
            propagation_policy: Some("Foreground".to_owned()),
            preconditions: Some(Box::new(Preconditions {
                uid: Some(fresh.metadata.uid.clone()),
                resource_version: Some(fresh.metadata.resource_version.clone()),
            })),
            ..DeleteOptions::default()
        };
        match self
            .ctx
            .sink
            .delete_typed::<JobObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(key.namespace().to_owned()),
                key.name(),
                &opts,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Claims the namespace's pods for `job` (adoption adds / release
    /// removes the tracking finalizer in the same write). A release that
    /// strips a tracking finalizer spends the sync's shared `budget` and is
    /// recorded as an in-flight removal right before ITS write; any error
    /// from that write (`404 NotFound` included) clears ONLY that pod's
    /// expectation, while every successful release stays in flight until
    /// the informer observes it. One the budget cannot cover is deferred
    /// WHOLE (controller ref and finalizer stay, the pod is not claimed)
    /// and reported in [`Claimed::deferred_release`]: the caller must not
    /// track over a snapshot missing a pod that still carries its
    /// finalizer. A pod whose removal is still in flight (`removing`) is
    /// never re-released from the stale cache (no write, not claimed): its
    /// observation re-queues the Job.
    async fn claim_pods(
        &self,
        key: &ObjectKey,
        job: &JobObj,
        removing: &HashSet<String>,
        budget: &mut FinalizerBudget,
    ) -> Result<Claimed, ControllerError> {
        let selector = effective_selector(job);
        let pods = crate::util::claim_candidates(
            &self.pod_lister,
            &job.metadata.namespace,
            &job.metadata.uid,
            Some(&selector),
        );
        let add_fin = |p: &mut Pod| {
            if !has_tracking_finalizer(p) {
                p.metadata
                    .finalizers
                    .push(JOB_TRACKING_FINALIZER.to_owned());
            }
        };
        let mut deferred_release = false;
        let drop_fin = |p: &mut Pod| {
            if has_tracking_finalizer(p) {
                if removing.contains(&p.metadata.uid) {
                    return false;
                }
                if !budget.take() {
                    deferred_release = true;
                    return false;
                }
                self.finalizers.expect(key, &p.metadata.uid);
            }
            p.metadata
                .finalizers
                .retain(|f| f != JOB_TRACKING_FINALIZER);
            true
        };
        // `p` is the pod BEFORE `drop_fin`: it carried the finalizer iff
        // `drop_fin` recorded this write's expectation.
        let release_failed = |p: &Pod| {
            if has_tracking_finalizer(p) {
                self.finalizers.observed(key, &p.metadata.uid);
            }
        };
        let pods = claim_children_with(
            &self.ctx,
            &job.0,
            Some(&selector),
            pods,
            |_| true,
            add_fin,
            drop_fin,
            release_failed,
        )
        .await?;
        Ok(Claimed {
            pods,
            deferred_release,
        })
    }

    /// Suspension bookkeeping (`Suspended` condition; resume resets
    /// `startTime`) and the first `startTime`.
    fn suspension(&self, st: &mut JobStatus, suspended: bool) {
        let now = self.ctx.now();
        if suspended {
            set_job_condition(st, SUSPENDED, "True", "JobSuspended", "Job suspended", now);
        } else {
            if set_job_condition(st, SUSPENDED, "False", "JobResumed", "Job resumed", now) {
                st.start_time = Some(now);
            }
            if st.start_time.is_none() {
                st.start_time = Some(now);
            }
        }
    }

    /// The Job `key` to sync, after bulk orphan cleanup (spending
    /// `budget`): `None` when it is gone, terminating or externally managed
    /// (nothing else to do this sync).
    async fn sync_target(
        &self,
        key: &ObjectKey,
        budget: &mut FinalizerBudget,
    ) -> Result<Option<Arc<JobObj>>, ControllerError> {
        // In-flight removals BEFORE the snapshot (see `removing` in `sync`).
        let removing = self.finalizers.pending(key);
        let orphan_key = format!("{}/{}", key.namespace(), key.name());
        let ns_pods = self
            .pod_lister
            .by_index(JOB_TRACKED_POD_OWNER_NAME_INDEX, &orphan_key)
            .unwrap_or_else(|_| self.pod_lister.list_namespace(key.namespace()));
        let Some(cached) = self.job_lister.get(key.namespace(), key.name()) else {
            self.forget(key);
            self.release_orphans(key, &ns_pods, &removing, None, budget)
                .await?;
            return Ok(None);
        };
        if is_externally_managed(&cached) {
            // Another controller owns this Job: no adoption, tracking,
            // creation, status update or deletion — but the TTL-after-
            // finished controller is independent of `managedBy` (upstream
            // `ttlafterfinished_controller.go`).
            self.forget(key);
            if is_finished(&cached) && cached.metadata.deletion_timestamp.is_none() {
                self.ttl(key, &cached).await?;
            }
            return Ok(None);
        }
        let cached = self.own_writes.freshest(key, cached);
        if cached.metadata.deletion_timestamp.is_some() {
            self.release_orphans(key, &ns_pods, &removing, None, budget)
                .await?;
            return Ok(None);
        }
        // Pods of a previous same-name Job (other UID) are released.
        let uid = Some(cached.metadata.uid.as_str());
        self.release_orphans(key, &ns_pods, &removing, uid, budget)
            .await?;
        Ok(Some(cached))
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        if let Some(pod) = key.name().strip_prefix(ORPHAN_POD_KEY_PREFIX) {
            return self.sync_orphan_pod(key.namespace(), pod).await;
        }
        // ONE tracking-finalizer allowance for every removal path below.
        let mut budget = FinalizerBudget::new();
        let Some(cached) = self.sync_target(key, &mut budget).await? else {
            return Ok(budget.drain(false).unwrap_or(ReconcileAction::Done));
        };
        // Upstream order: read expectations BEFORE listing pods, so a
        // creation observed while this sync awaits cannot pair a stale pod
        // snapshot with satisfied expectations (duplicate replacements).
        let needs_sync = self.expectations.satisfied_expectations(key);
        // Same for in-flight finalizer removals: an observation landing
        // after the pod snapshot must not un-hide a pod the snapshot still
        // shows with its finalizer (it would be counted twice).
        let removing = self.finalizers.pending(key);
        let Claimed {
            pods,
            deferred_release,
        } = self
            .claim_pods(key, &cached, &removing, &mut budget)
            .await?;
        if deferred_release {
            // A selector-mismatched pod still carrying its controller ref
            // and tracking finalizer is missing from `pods`: `track` would
            // take it for finalized (counting an uncounted success it never
            // released, possibly completing the Job). Drain it first.
            return Ok(ReconcileAction::RequeueAfter(Duration::ZERO));
        }
        let now = self.ctx.now();
        let first_seen = self.first_seen.observe(key, &cached, &pods, now);
        let delayed = delayed_failed_pods(&cached, &pods, &removing, |p| {
            finish_time_seen(p, &first_seen, now)
        });
        let delayed_uids: HashSet<String> =
            delayed.values().map(|p| p.metadata.uid.clone()).collect();
        let delayed_failures = delayed_new_failures(&cached, &delayed, &removing);
        let (persisted, desired, fin, full) = self
            .track(
                key,
                Arc::clone(&cached),
                &pods,
                &removing,
                &delayed_uids,
                &mut budget,
            )
            .await?;
        self.backoff.record(
            key,
            persisted.metadata.generation,
            fin.successes,
            fin.failures,
            self.ctx.clock.now_monotonic(),
        );
        let mut job = self.with_status(&persisted, desired);
        if is_finished(&job) {
            self.backoff.forget(key);
            let job = self.write_status(&persisted, job.status.clone()).await?;
            self.ttl(key, &job).await?;
            // More finished pods than one sync records (or removals the
            // shared budget deferred): come back for them at once.
            return Ok(budget.drain(fin.truncated).unwrap_or(ReconcileAction::Done));
        }
        let active: Vec<Arc<PodObj>> = pods.iter().filter(|p| is_active(p)).cloned().collect();
        let suspended = job.spec.suspend.unwrap_or(false);
        let mut st = job.status.clone();
        self.suspension(&mut st, suspended);
        job.status = st;
        let mut result = Ok(());
        let mut backoff_wake = None;
        // Termination criteria over the FULL pod snapshot (status writes
        // stay batched): a truncated batch is projected forward first.
        // `manage` plans over the same projection: an index completed in
        // the snapshot but beyond this sync's batch is never re-launched.
        let projected = full
            .as_ref()
            .map(|full| project_full_snapshot(&job, &fin, full));
        let outcome = self.outcome(
            projected.as_ref().unwrap_or(&job),
            &active,
            fin.fail_job || full.as_ref().is_some_and(|f| f.fail_job),
            delayed_failures,
        );
        let finishing = outcome.is_some();
        if let Some(outcome) = outcome {
            job = self.finish(key, &job, &pods, &active, outcome).await?;
        } else if needs_sync {
            let snap = Snapshot {
                pods: &pods,
                active: &active,
                removing: &removing,
                delayed: &delayed,
                first_seen: &first_seen,
            };
            let planned = projected.as_ref().unwrap_or(&job);
            (result, backoff_wake) = self
                .manage(key, planned, &snap, suspended, &mut budget)
                .await;
        }
        let st = &mut job.status;
        st.active = if finishing {
            0
        } else {
            i32::try_from(active.len()).unwrap_or(i32::MAX)
        };
        // `ready <= active` (upstream status validation).
        st.ready = Some(if finishing {
            0
        } else {
            i32::try_from(active.iter().filter(|p| is_pod_ready(p)).count()).unwrap_or(i32::MAX)
        });
        st.terminating = Some(
            i32::try_from(pods.iter().filter(|p| is_terminating(p)).count()).unwrap_or(i32::MAX),
        );
        let job = self.write_status(&persisted, job.status.clone()).await?;
        result?;
        self.schedule_deadline(key, &job);
        if let Some(d) = backoff_wake {
            self.timer.schedule_after_ref(key, d);
        }
        if is_finished(&job) {
            self.backoff.forget(key);
            self.ttl(key, &job).await?;
        }
        // Pending removals (deferred scale-down / duplicate deletions too)
        // drain immediately, ahead of a (possibly long) expectation TTL:
        // each drained sync makes progress, and the expectations
        // themselves still gate `manage`.
        Ok(match budget.drain(fin.truncated) {
            Some(action) => action,
            None => match expectation_requeue(self.expectations.remaining_ttl(key), needs_sync) {
                Some(after) => ReconcileAction::RequeueAfter(after),
                None => ReconcileAction::Done,
            },
        })
    }

    /// Upstream `deleteJobPods`: each pod's tracking finalizer is removed
    /// FIRST (`resourceVersion`-checked update; a conflict fails the sync
    /// and is retried), then the pod is deleted (UID precondition). A pod
    /// the controller deletes is therefore never classified — never a
    /// failure — even by a new leader without this term's memory. A pod
    /// whose removal the shared `budget` cannot cover is NOT deleted (it
    /// waits for the next sync, finalizer first).
    async fn delete_untracked(
        &self,
        key: &ObjectKey,
        victims: Vec<Arc<PodObj>>,
        removing: &HashSet<String>,
        budget: &mut FinalizerBudget,
    ) -> Result<(), ControllerError> {
        let mut first_err = None;
        let mut ready: Vec<Arc<PodObj>> = Vec::with_capacity(victims.len());
        for pod in victims {
            if has_tracking_finalizer(&pod) && !removing.contains(&pod.metadata.uid) {
                if !budget.take() {
                    continue;
                }
                if let Err(e) = self.remove_finalizer(key, &pod).await {
                    first_err.get_or_insert(e);
                    continue;
                }
            }
            ready.push(pod);
        }
        if let Err(e) = self.delete_pods(key, &ready).await {
            first_err.get_or_insert(e);
        }
        first_err.map_or(Ok(()), Err)
    }

    /// One `manageJob` pass: deletions (tracking finalizer dropped first),
    /// then creations unless the pod-failure backoff is pending (returned
    /// as the wake-up). With `backoffLimitPerIndex` the backoff is per
    /// index (upstream `getPodCreationInfoForIndependentIndexes`): ready
    /// indexes are created, the earliest pending one is the wake-up.
    async fn manage(
        &self,
        key: &ObjectKey,
        job: &Job,
        snap: &Snapshot<'_>,
        suspended: bool,
        budget: &mut FinalizerBudget,
    ) -> (Result<(), ControllerError>, Option<Duration>) {
        let mut plan = if suspended {
            Plan {
                scale_down: snap.active.to_vec(),
                ..Plan::default()
            }
        } else {
            self.plan(job, snap.active, snap.pods)
        };
        let mut victims = core::mem::take(&mut plan.deletes);
        victims.extend(plan.scale_down);
        if victims.len() > JOB_BURST {
            victims.truncate(JOB_BURST);
            budget.exhausted = true;
        }
        // Deferred victims (budget) still end the pass: no creation next
        // to them.
        let deleted = !victims.is_empty();
        if let Err(e) = self
            .delete_untracked(key, victims, snap.removing, budget)
            .await
        {
            return (Err(e), None);
        }
        // Duplicate / scale-down deletions end the pass: the creation
        // budget is recomputed from the NEXT observed snapshot (the deletion
        // expectations re-queue the Job), never next to still-nonterminal
        // victims.
        if deleted || plan.creates.is_empty() {
            return (Ok(()), None);
        }
        if job.spec.backoff_limit_per_index.is_some() && is_indexed(job) {
            let now = self.ctx.now();
            let mut ready = Vec::with_capacity(plan.creates.len());
            let mut wait: Option<Duration> = None;
            for c in plan.creates {
                let rem = c
                    .and_then(|ix| snap.delayed.get(&ix))
                    .map_or(Duration::ZERO, |p| {
                        index_backoff_since(p, finish_time_seen(p, snap.first_seen, now), now)
                    });
                if rem.is_zero() {
                    ready.push(c);
                } else {
                    wait = Some(wait.map_or(rem, |w| w.min(rem)));
                }
            }
            if ready.is_empty() {
                return (Ok(()), wait);
            }
            return (self.create_pods(key, job, snap.delayed, ready).await, wait);
        }
        let wait = self.backoff.remaining(key, self.ctx.clock.now_monotonic());
        if wait.is_zero() {
            (
                self.create_pods(key, job, snap.delayed, plan.creates).await,
                None,
            )
        } else {
            (Ok(()), Some(wait))
        }
    }

    /// The `activeDeadlineSeconds` wake-up — never once an interim outcome
    /// (`FailureTarget` / `SuccessCriteriaMet`) exists: pod events drive the
    /// terminal condition from there (an expired deadline would otherwise
    /// re-queue the Job in a hot loop while pods terminate).
    fn schedule_deadline(&self, key: &ObjectKey, job: &Job) {
        if job.spec.suspend.unwrap_or(false)
            || is_finished(job)
            || condition_true(&job.status, FAILURE_TARGET)
            || condition_true(&job.status, SUCCESS_CRITERIA_MET)
        {
            return;
        }
        if let (Some(ads), Some(start)) = (job.spec.active_deadline_seconds, job.status.start_time)
        {
            let at = time_add_secs(start, ads);
            self.timer
                .schedule_after_ref(key, until(self.ctx.now(), at));
        }
    }
}

fn completions_reached() -> Outcome {
    Outcome::Succeed(
        REASON_COMPLETIONS_REACHED,
        "Reached expected number of succeeded pods".to_owned(),
    )
}

fn index_failure_count(pod: &Pod) -> u32 {
    pod.metadata
        .annotation(JOB_INDEX_FAILURE_COUNT)
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0)
}

fn index_ignored_failure_count(pod: &Pod) -> u32 {
    pod.metadata
        .annotation(JOB_INDEX_IGNORED_FAILURE_COUNT)
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0)
}

/// Newly observed counted (non-`Ignore`d) failures whose finalizer —
/// hence status record — is delayed until the replacement exists: they
/// still count toward the global `backoffLimit` decision BEFORE any
/// replacement is planned.
fn delayed_new_failures(
    job: &Job,
    delayed: &BTreeMap<u32, Arc<PodObj>>,
    removing: &HashSet<String>,
) -> usize {
    let recorded: HashSet<&str> = job
        .status
        .uncounted_terminated_pods
        .as_deref()
        .map(|u| u.failed.iter().map(String::as_str).collect())
        .unwrap_or_default();
    delayed
        .values()
        .filter(|p| {
            has_tracking_finalizer(p)
                && !removing.contains(&p.metadata.uid)
                && !recorded.contains(p.metadata.uid.as_str())
                && policy_action(job, p) != Some("Ignore")
        })
        .count()
}

/// `job` with its status projected over the FULL classified snapshot
/// (`full`) instead of the [`MAX_UNCOUNTED_PODS`]-truncated batch `fin`
/// that is actually written: every newly completed / failed index and
/// every newly failed pod counts for the termination decision.
fn project_full_snapshot(job: &Job, fin: &Finished, full: &Finished) -> Job {
    let mut out = job.clone();
    let bound = completions_bound(job);
    let st = &mut out.status;
    let mut completed = IndexSet::parse(&st.completed_indexes, bound);
    for &ix in &full.new_indexes {
        completed.insert(ix);
    }
    let mut failed_idx = IndexSet::parse(st.failed_indexes.as_deref().unwrap_or(""), bound);
    for &ix in &full.failed_indexes {
        failed_idx.insert(ix);
    }
    if is_indexed(job) {
        st.completed_indexes = completed.format();
        st.succeeded = i32::try_from(completed.total()).unwrap_or(i32::MAX);
    } else {
        let extra = full.succeeded.len().saturating_sub(fin.succeeded.len());
        st.succeeded = st
            .succeeded
            .saturating_add(i32::try_from(extra).unwrap_or(i32::MAX));
    }
    if job.spec.backoff_limit_per_index.is_some() {
        st.failed_indexes = Some(failed_idx.format());
    }
    let mut uncounted = st
        .uncounted_terminated_pods
        .as_deref()
        .cloned()
        .unwrap_or_default();
    let batch: HashSet<&str> = fin.failed.iter().map(String::as_str).collect();
    uncounted.failed.extend(
        full.failed
            .iter()
            .filter(|u| !batch.contains(u.as_str()))
            .cloned(),
    );
    st.uncounted_terminated_pods = Some(Box::new(uncounted));
    out
}

/// Upstream `podPhaseToOrdinal`: Pending < Unknown < Running (others 0).
fn phase_ordinal(pod: &Pod) -> u8 {
    match pod.status.phase.as_str() {
        "Unknown" => 1,
        "Running" => 2,
        _ => 0,
    }
}

/// Upstream `podReadyTime`: the `Ready=True` transition (zero otherwise).
fn ready_since(pod: &Pod) -> Time {
    pod.status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready" && c.status == "True")
        .map(|c| c.last_transition_time)
        .unwrap_or_default()
}

fn max_container_restarts(pod: &Pod) -> i32 {
    pod.status
        .container_statuses
        .iter()
        .map(|c| c.restart_count)
        .max()
        .unwrap_or(0)
        .max(0)
}

/// `true` when `name` is a restartable (sidecar) init container of `pod`
/// (`restartPolicy: Always`).
fn is_sidecar(pod: &Pod, name: &str) -> bool {
    pod.spec
        .init_containers
        .iter()
        .any(|c| c.name == name && c.restart_policy.as_deref() == Some("Always"))
}

/// Upstream `maxContainerRestarts`' sidecar half: the highest restart
/// count among restartable init containers.
fn max_sidecar_restarts(pod: &Pod) -> i32 {
    pod.status
        .init_container_statuses
        .iter()
        .filter(|c| is_sidecar(pod, &c.name))
        .map(|c| c.restart_count)
        .max()
        .unwrap_or(0)
        .max(0)
}

/// Upstream `afterOrZero`: zero first, then newer before older.
fn after_or_zero(a: Time, b: Time) -> bool {
    if a.is_zero() || b.is_zero() {
        a.is_zero()
    } else {
        a > b
    }
}

/// Upstream `controller.ActivePods.Less` (`controller_utils.go`), the
/// Job controller's removal order: unassigned < assigned; Pending <
/// Unknown < Running; not ready < ready; ready more recently < longer
/// (zero first); more container restarts < fewer, then more sidecar
/// (restartable init container) restarts < fewer; newer (zero first) <
/// older. No node-crowding rank (that is the ReplicaSet ranking).
#[must_use]
pub fn active_pods_less(a: &Pod, b: &Pod) -> bool {
    let (na, nb) = (&a.spec.node_name, &b.spec.node_name);
    if na != nb && (na.is_empty() || nb.is_empty()) {
        return na.is_empty();
    }
    if phase_ordinal(a) != phase_ordinal(b) {
        return phase_ordinal(a) < phase_ordinal(b);
    }
    let (ra, rb) = (is_pod_ready(a), is_pod_ready(b));
    if ra != rb {
        return !ra;
    }
    if ra && rb {
        let (ta, tb) = (ready_since(a), ready_since(b));
        if ta != tb {
            return after_or_zero(ta, tb);
        }
    }
    let (ca, cb) = (max_container_restarts(a), max_container_restarts(b));
    if ca != cb {
        return ca > cb;
    }
    // Upstream v1.37 `compareMaxContainerRestarts`: regular-container ties
    // fall back to the restartable init (sidecar) containers.
    let (sa, sb) = (max_sidecar_restarts(a), max_sidecar_restarts(b));
    if sa != sb {
        return sa > sb;
    }
    let (ta, tb) = (a.metadata.creation_timestamp, b.metadata.creation_timestamp);
    if ta != tb {
        return after_or_zero(ta, tb);
    }
    false
}

/// The first `n` of `pods` in [`active_pods_less`] order (stable).
fn active_pods_for_removal(pods: &[Arc<PodObj>], n: usize) -> Vec<Arc<PodObj>> {
    let mut sorted = pods.to_vec();
    sorted.sort_by(|a, b| {
        if active_pods_less(a, b) {
            core::cmp::Ordering::Less
        } else if active_pods_less(b, a) {
            core::cmp::Ordering::Greater
        } else {
            core::cmp::Ordering::Equal
        }
    });
    sorted.truncate(n);
    sorted
}

/// `true` when this failed pod ends its index (`FailIndex`, the per-index
/// limit exhausted) or the Job (`FailJob`): nothing to retry, so its
/// finalizer is never delayed.
fn ends_index_or_job(job: &Job, pod: &Pod, limit: i32) -> bool {
    match policy_action(job, pod) {
        Some("Ignore") => false,
        Some("FailIndex" | "FailJob") => true,
        _ => i64::from(index_failure_count(pod)) + 1 > i64::from(limit),
    }
}

/// Upstream `getPodsWithDelayedDeletionPerIndex` (`backoffLimitPerIndex`):
/// per retryable index with no active pod and not succeeded (neither in
/// the persisted `completedIndexes` NOR a `Succeeded` pod of the current
/// snapshot), its failed pod with the highest absolute failure count
/// (latest finish on ties) — the one whose finalizer (hence deletion) is
/// delayed until the replacement exists, so the count survives garbage
/// collection. Empty once an interim / terminal condition is set or the
/// Job is being deleted. Only TRACKED pods qualify (tracking finalizer
/// present, its removal not in flight): an untracked pod — e.g. one the
/// controller deleted on scale-down, kept visible by another finalizer —
/// is no failure of its index and never a predecessor. `finish` is the
/// pod's finish time ([`finish_time_seen`]).
fn delayed_failed_pods(
    job: &Job,
    pods: &[Arc<PodObj>],
    removing: &HashSet<String>,
    finish: impl Fn(&Pod) -> Time,
) -> BTreeMap<u32, Arc<PodObj>> {
    let mut out: BTreeMap<u32, Arc<PodObj>> = BTreeMap::new();
    let Some(limit) = job.spec.backoff_limit_per_index else {
        return out;
    };
    let st = &job.status;
    if !is_indexed(job)
        || job.metadata.deletion_timestamp.is_some()
        || is_finished(job)
        || condition_true(st, FAILURE_TARGET)
        || condition_true(st, SUCCESS_CRITERIA_MET)
    {
        return out;
    }
    let bound = completions_bound(job);
    let failed_idx = IndexSet::parse(st.failed_indexes.as_deref().unwrap_or(""), bound);
    let completed = IndexSet::parse(&st.completed_indexes, bound);
    let active: BTreeSet<u32> = pods
        .iter()
        .filter(|p| is_active(p))
        .filter_map(|p| valid_index(job, p))
        .collect();
    let succeeded: BTreeSet<u32> = pods
        .iter()
        .filter(|p| p.status.phase == phase::SUCCEEDED)
        .filter_map(|p| valid_index(job, p))
        .collect();
    for p in pods.iter().filter(|p| {
        is_pod_failed(p, job) && has_tracking_finalizer(p) && !removing.contains(&p.metadata.uid)
    }) {
        let Some(ix) = valid_index(job, p) else {
            continue;
        };
        if failed_idx.contains(ix)
            || completed.contains(ix)
            || succeeded.contains(&ix)
            || active.contains(&ix)
            || ends_index_or_job(job, p, limit)
        {
            continue;
        }
        let replaces = out.get(&ix).is_none_or(|prev| {
            index_absolute_failures(prev) <= index_absolute_failures(p) && finish(p) >= finish(prev)
        });
        if replaces {
            out.insert(ix, Arc::clone(p));
        }
    }
    out
}

/// Per-index `(failure, ignored-failure)` counts for the indexes about to
/// be (re)created (upstream `getNewIndexFailureCounts`): BOTH counters
/// come from the index's single predecessor — its delayed failed pod
/// ([`delayed_failed_pods`]: tracked pods only) — plus one on the
/// matching counter (policy-`Ignore`d failures increment the ignored
/// count). No predecessor: `(0, 0)`. Bounded by one creation burst
/// ([`MAX_POD_CREATE_BURST`]).
fn index_failures(
    job: &Job,
    delayed: &BTreeMap<u32, Arc<PodObj>>,
    creating: &[Option<u32>],
) -> BTreeMap<u32, (u32, u32)> {
    creating
        .iter()
        .flatten()
        .filter_map(|&ix| {
            let p = delayed.get(&ix)?;
            let ignored = policy_action(job, p) == Some("Ignore");
            let f = index_failure_count(p).saturating_add(u32::from(!ignored));
            let ig = index_ignored_failure_count(p).saturating_add(u32::from(ignored));
            Some((ix, (f, ig)))
        })
        .collect()
}

/// Maps a stored reason back onto the static reason it came from.
fn reason_static(reason: &str) -> &'static str {
    match reason {
        REASON_BACKOFF_LIMIT => REASON_BACKOFF_LIMIT,
        REASON_DEADLINE => REASON_DEADLINE,
        REASON_COMPLETIONS_REACHED => REASON_COMPLETIONS_REACHED,
        REASON_SUCCESS_POLICY => REASON_SUCCESS_POLICY,
        REASON_MAX_FAILED_INDEXES => REASON_MAX_FAILED_INDEXES,
        REASON_FAILED_INDEXES => REASON_FAILED_INDEXES,
        _ => REASON_POD_FAILURE_POLICY,
    }
}

/// Upstream `addCompletionIndexEnvVariables`.
fn add_index_env(pod: &mut Pod) {
    let env = EnvVar {
        name: "JOB_COMPLETION_INDEX".to_owned(),
        value: String::new(),
        value_from: Some(Box::new(EnvVarSource {
            field_ref: Some(Box::new(ObjectFieldSelector {
                api_version: "v1".to_owned(),
                field_path: format!("metadata.labels['{JOB_COMPLETION_INDEX}']"),
            })),
            ..EnvVarSource::default()
        })),
    };
    for c in pod
        .spec
        .init_containers
        .iter_mut()
        .chain(pod.spec.containers.iter_mut().flatten())
    {
        if !c.env.iter().any(|e| e.name == env.name) {
            c.env.push(env.clone());
        }
    }
}

impl<C, S> Reconciler<ObjectKey> for JobController<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.sync(&key).await
    }
}

/// Remaining time until `job`'s `activeDeadlineSeconds` (for diagnostics).
#[must_use]
pub fn deadline_remaining(job: &Job, now: Time) -> Option<Duration> {
    let (ads, start) = (job.spec.active_deadline_seconds?, job.status.start_time?);
    Some(until(now, time_add_secs(start, ads)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_batch::{PodFailurePolicyOnExitCodesRequirement, PodFailurePolicyRule};
    use rk_api_core::{ContainerState, ContainerStateTerminated, ContainerStatus};

    #[test]
    fn indexed_generate_name_truncates_the_job_name_not_the_index() {
        // Upstream `TestPodGenerateNameWithIndex`.
        assert_eq!(pod_generate_name_with_index("my-job", 1), "my-job-1-");
        let long = "a".repeat(63);
        for index in [0, 7, 42, 1_000, 99_999] {
            let got = pod_generate_name_with_index(&long, index);
            let suffix = format!("-{index}-");
            assert_eq!(got.len(), 58, "{got}");
            assert!(got.ends_with(&suffix), "{got}");
            assert_eq!(got, format!("{}{suffix}", "a".repeat(58 - suffix.len())));
        }
        // Exactly at the limit: nothing is cut.
        let fits = "b".repeat(55);
        assert_eq!(pod_generate_name_with_index(&fits, 0), format!("{fits}-0-"));
        assert_eq!(
            pod_generate_name_with_index(&"b".repeat(56), 0),
            format!("{}-0-", "b".repeat(55))
        );
    }

    #[test]
    fn index_set_is_compact_intervals() {
        let s = IndexSet::parse("0,2-4,7", 100);
        assert_eq!(s.intervals(), &[(0, 0), (2, 4), (7, 7)]);
        assert_eq!(s.format(), "0,2-4,7");
        assert_eq!(s.total(), 5);
        assert!(s.contains(3) && !s.contains(5) && !s.contains(1));
        assert_eq!(IndexSet::default().format(), "");
        // Bounded by `completions` (elastic shrink trims), garbage dropped,
        // overlapping / adjacent parts merged.
        assert_eq!(IndexSet::parse("0-9,x,5-3,12", 6).format(), "0-5");
        assert_eq!(IndexSet::parse("3,1-2,4", 10).intervals(), &[(1, 4)]);
        // A million indexes are ONE interval.
        let big = IndexSet::parse("0-999999", 1_000_000);
        assert_eq!(big.intervals().len(), 1);
        assert_eq!(big.total(), 1_000_000);
        let mut m = IndexSet::default();
        for i in [5, 3, 4, 9, 7, 8, 0] {
            assert!(m.insert(i));
        }
        assert!(!m.insert(4));
        assert_eq!(m.format(), "0,3-5,7-9");
        assert!(m.insert(6));
        assert_eq!(m.format(), "0,3-9");
        assert!(m.insert(u32::MAX));
        assert_eq!(m.format(), format!("0,3-9,{}", u32::MAX));
        let u = IndexSet::parse("0-2", 10).union(&IndexSet::parse("3,6", 10));
        assert_eq!(u.format(), "0-3,6");
        assert_eq!(u.first_missing(10, |i| i == 4, 3), vec![5, 7, 8]);
        assert_eq!(u.first_missing(5, |_| false, 10), vec![4]);
        // Walks gaps only: a huge covered prefix costs nothing.
        assert_eq!(
            big.first_missing(1_000_000, |_| false, 5),
            Vec::<u32>::new()
        );
        assert_eq!(
            big.first_missing(1_000_002, |_| false, 5),
            vec![1_000_000, 1_000_001]
        );
        assert_eq!(
            IndexSet::parse("0-999999", 2_000_000).first_missing(2_000_000, |_| false, 2),
            vec![1_000_000, 1_000_001]
        );
    }

    /// Astra R2 P2-1: upstream v1.37 writes runs of two as `a,b`.
    #[test]
    fn index_set_formats_pairs_with_commas() {
        assert_eq!(
            IndexSet::parse("0-1,3-5,7-8,10", 20).format(),
            "0,1,3-5,7,8,10"
        );
        assert_eq!(IndexSet::parse("0,1", 20).intervals(), &[(0, 1)]);
        assert_eq!(
            IndexSet::parse(&IndexSet::parse("4-5", 20).format(), 20),
            IndexSet::parse("4-5", 20)
        );
    }

    fn pod_at(uid: &str, phase_: &str, index: Option<u32>, failures: Option<u32>) -> Arc<PodObj> {
        let mut p = Pod::default();
        p.metadata.uid = uid.to_owned();
        p.metadata.name = uid.to_owned();
        p.metadata.finalizers = vec![JOB_TRACKING_FINALIZER.to_owned()];
        phase_.clone_into(&mut p.status.phase);
        let mut ann = BTreeMap::new();
        if let Some(i) = index {
            ann.insert(JOB_COMPLETION_INDEX.to_owned(), i.to_string());
        }
        if let Some(f) = failures {
            ann.insert(JOB_INDEX_FAILURE_COUNT.to_owned(), f.to_string());
        }
        p.metadata.annotations = Some(ann);
        Arc::new(Kube::new(p))
    }

    /// Astra R5 P1-5: one `JOB_BURST` allowance per sync; a refused take
    /// marks it exhausted (immediate drain requeue).
    #[test]
    fn finalizer_budget_is_one_burst_per_sync() {
        let now = Some(ReconcileAction::RequeueAfter(Duration::ZERO));
        let mut b = FinalizerBudget::new();
        assert_eq!(b.drain(false), None);
        assert_eq!(b.drain(true), now, "a truncated status batch drains");
        assert!((0..JOB_BURST).all(|_| b.take()));
        assert_eq!(b.remaining, 0);
        assert!(!b.exhausted, "spending exactly the burst defers nothing");
        assert_eq!(b.drain(false), None);
        assert!(!b.take());
        assert!(b.exhausted);
        assert_eq!(b.drain(false), now);
    }

    /// Astra R2 P1-J10: at most `MAX_UNCOUNTED_PODS` finished pods are
    /// recorded per sync; the rest wait for the next one.
    #[test]
    fn classify_caps_uncounted_pods_per_sync() {
        let mut j = Job::default();
        j.spec.completions = Some(2_000);
        let pods: Vec<Arc<PodObj>> = (0..1_200)
            .map(|i| pod_at(&format!("p{i}"), phase::SUCCEEDED, None, None))
            .collect();
        let none = HashSet::new();
        let empty = IndexSet::default();
        let fin = classify(
            MAX_UNCOUNTED_PODS,
            &j,
            &pods,
            &UncountedTerminatedPods::default(),
            &none,
            &none,
            &empty,
            &empty,
        );
        assert_eq!(fin.succeeded.len(), MAX_UNCOUNTED_PODS);
        assert!(fin.truncated);
        // Already-recorded entries count toward the cap.
        let uncounted = UncountedTerminatedPods {
            succeeded: (0..450).map(|i| format!("p{i}")).collect(),
            ..UncountedTerminatedPods::default()
        };
        let fin = classify(
            MAX_UNCOUNTED_PODS,
            &j,
            &pods,
            &uncounted,
            &none,
            &none,
            &empty,
            &empty,
        );
        assert_eq!(fin.succeeded.len(), MAX_UNCOUNTED_PODS - 450);
        assert!(fin.truncated);
        let few: Vec<Arc<PodObj>> = pods.iter().take(10).cloned().collect();
        let fin = classify(
            MAX_UNCOUNTED_PODS,
            &j,
            &few,
            &UncountedTerminatedPods::default(),
            &none,
            &none,
            &empty,
            &empty,
        );
        assert_eq!(fin.succeeded.len(), 10);
        assert!(!fin.truncated);
    }

    /// Astra R2 P1-J4: once `SuccessCriteriaMet=True` is persisted a late
    /// `FailJob` pod failure never yields `FailureTarget`.
    #[test]
    fn late_fail_job_after_success_criteria_is_an_ordinary_failure() {
        let mut j = Job::default();
        j.spec.completions = Some(2);
        j.spec.completion_mode = Some("Indexed".to_owned());
        j.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
            rules: Some(vec![PodFailurePolicyRule {
                action: "FailJob".to_owned(),
                on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
                    container_name: None,
                    operator: "In".to_owned(),
                    values: Some(vec![42]),
                })),
                on_pod_conditions: Vec::new(),
                ..PodFailurePolicyRule::default()
            }]),
        }));
        let mut p = (*pod_at("late", phase::FAILED, Some(1), None)).clone();
        p.status.container_statuses = vec![ContainerStatus {
            name: "c".to_owned(),
            state: ContainerState {
                terminated: Some(Box::new(ContainerStateTerminated {
                    exit_code: 42,
                    ..ContainerStateTerminated::default()
                })),
                ..ContainerState::default()
            },
            ..ContainerStatus::default()
        }];
        let pods = vec![Arc::new(p)];
        let none = HashSet::new();
        let empty = IndexSet::default();
        let run = |j: &Job| {
            classify(
                MAX_UNCOUNTED_PODS,
                j,
                &pods,
                &UncountedTerminatedPods::default(),
                &none,
                &none,
                &empty,
                &empty,
            )
        };
        assert!(run(&j).fail_job, "fresh: FailJob applies");
        set_job_condition(
            &mut j.status,
            SUCCESS_CRITERIA_MET,
            "True",
            REASON_SUCCESS_POLICY,
            "Matched rules at index 0",
            Time::from_unix_seconds(1),
        );
        let fin = run(&j);
        assert!(!fin.fail_job, "SuccessCriteriaMet is final");
        assert_eq!(fin.failed, vec!["late".to_owned()]);
    }

    /// Astra R2 P1-J2: the highest-count failed pod of a retryable index
    /// without an active pod keeps its finalizer; ended / active / already
    /// failed indexes do not.
    #[test]
    fn delayed_failed_pods_follow_upstream() {
        let mut j = Job::default();
        j.spec.completions = Some(5);
        j.spec.completion_mode = Some("Indexed".to_owned());
        j.spec.backoff_limit_per_index = Some(2);
        j.status.failed_indexes = Some("4".to_owned());
        let pods = vec![
            pod_at("a0", phase::FAILED, Some(0), Some(0)),
            pod_at("b0", phase::FAILED, Some(0), Some(1)),
            pod_at("a1", phase::FAILED, Some(1), None),
            pod_at("r1", phase::RUNNING, Some(1), Some(1)),
            pod_at("a2", phase::FAILED, Some(2), Some(2)),
            pod_at("a3", phase::SUCCEEDED, Some(3), None),
            pod_at("a4", phase::FAILED, Some(4), Some(0)),
        ];
        let none = HashSet::new();
        let fin = |p: &Pod| pod_finish_time(p, T0);
        let d = delayed_failed_pods(&j, &pods, &none, fin);
        let got: Vec<(u32, &str)> = d
            .iter()
            .map(|(i, p)| (*i, p.metadata.uid.as_str()))
            .collect();
        assert_eq!(got, vec![(0, "b0")]);
        // Astra R3 P1-9: a succeeded index (persisted OR a `Succeeded` pod
        // in this snapshot) never delays its failed predecessor.
        let mut done = j.clone();
        done.status.completed_indexes = "0".to_owned();
        assert!(delayed_failed_pods(&done, &pods, &none, fin).is_empty());
        let mut with_success = pods.clone();
        with_success.push(pod_at("s0", phase::SUCCEEDED, Some(0), Some(1)));
        assert!(delayed_failed_pods(&j, &with_success, &none, fin).is_empty());
        // An interim condition releases everything.
        set_job_condition(
            &mut j.status,
            FAILURE_TARGET,
            "True",
            REASON_MAX_FAILED_INDEXES,
            "x",
            Time::from_unix_seconds(1),
        );
        assert!(delayed_failed_pods(&j, &pods, &none, fin).is_empty());
        j.status = JobStatus::default();
        j.spec.backoff_limit_per_index = None;
        assert!(delayed_failed_pods(&j, &pods, &none, fin).is_empty());
        // Per-index backoff: 10s, 20s, ... from the pod's failure count.
        assert_eq!(failure_backoff(0), Duration::ZERO);
        assert_eq!(failure_backoff(1), Duration::from_secs(10));
        assert_eq!(failure_backoff(2), Duration::from_secs(20));
        assert_eq!(failure_backoff(40), MAX_POD_FAILURE_BACKOFF);
    }

    const T0: Time = Time::from_unix_seconds(1_000_000);

    fn with_ann(pod: &Arc<PodObj>, key: &str, v: &str) -> Arc<PodObj> {
        let mut p = (**pod).clone();
        p.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(key.to_owned(), v.to_owned());
        Arc::new(p)
    }

    /// Astra R3 P1-8: the per-index backoff runs from the PERSISTED finish
    /// time (upstream `getFinishedTime` fallbacks) of absolute failures.
    #[test]
    fn index_backoff_runs_from_persisted_finish_time() {
        let at = |s: i64| Time::from_unix_seconds(1_000_000 + s);
        let mut p = (*pod_at("f", phase::FAILED, Some(0), Some(6))).clone();
        p.metadata.creation_timestamp = at(-5_000);
        // creationTimestamp fallback.
        assert_eq!(pod_finish_time(&p, at(0)), at(-5_000));
        p.metadata.deletion_timestamp = Some(at(-900));
        p.metadata.deletion_grace_period_seconds = Some(30);
        assert_eq!(pod_finish_time(&p, at(0)), at(-930));
        p.status.conditions = vec![rk_api_core::PodCondition {
            type_: "Ready".to_owned(),
            status: "False".to_owned(),
            last_transition_time: at(-800),
            ..rk_api_core::PodCondition::default()
        }];
        assert_eq!(pod_finish_time(&p, at(0)), at(-800));
        let term = |t: Time| ContainerStatus {
            name: "c".to_owned(),
            state: ContainerState {
                terminated: Some(Box::new(ContainerStateTerminated {
                    finished_at: t,
                    ..ContainerStateTerminated::default()
                })),
                ..ContainerState::default()
            },
            ..ContainerStatus::default()
        };
        p.status.container_statuses = vec![term(at(-700)), term(at(-650))];
        assert_eq!(pod_finish_time(&p, at(0)), at(-650));
        // A container without finishedAt: fall back to the condition.
        p.status.container_statuses.push(term(Time::default()));
        assert_eq!(pod_finish_time(&p, at(0)), at(-800));
        p.status.container_statuses.pop();
        // 7 failures: 600s cap, already elapsed (650s ago).
        assert_eq!(index_backoff_remaining(&p, at(0)), Duration::ZERO);
        assert_eq!(
            index_backoff_remaining(&p, at(-60)),
            Duration::from_secs(10)
        );
        // Nothing persisted at all: `now`.
        let bare = Pod::default();
        assert_eq!(pod_finish_time(&bare, at(7)), at(7));
        assert_eq!(persisted_finish_time(&bare), None);
        // Ignored failures add to the backoff (10s -> 20s -> 40s).
        let base = pod_at("i", phase::FAILED, Some(0), Some(0));
        let mut q = (*base).clone();
        q.metadata.creation_timestamp = at(0);
        let q = Arc::new(q);
        assert_eq!(index_backoff_remaining(&q, at(0)), Duration::from_secs(10));
        let q1 = with_ann(&q, JOB_INDEX_IGNORED_FAILURE_COUNT, "1");
        assert_eq!(index_backoff_remaining(&q1, at(0)), Duration::from_secs(20));
        let q2 = with_ann(&q, JOB_INDEX_IGNORED_FAILURE_COUNT, "2");
        assert_eq!(index_backoff_remaining(&q2, at(0)), Duration::from_secs(40));
    }

    /// Astra R3 P1-7 / R4 P1-3: both counters transfer from the index's
    /// single predecessor (its delayed failed pod, a deleted Running pod
    /// under `TerminatingOrFailed` included); no predecessor: nothing.
    #[test]
    fn index_failures_transfer_both_counters() {
        let mut j = Job::default();
        j.spec.completions = Some(3);
        j.spec.completion_mode = Some("Indexed".to_owned());
        j.spec.backoff_limit_per_index = Some(5);
        let mut deleting = (*pod_at("d", phase::RUNNING, Some(0), Some(2))).clone();
        deleting.metadata.deletion_timestamp = Some(T0);
        let pods = vec![
            Arc::new(deleting),
            pod_at("ig", phase::FAILED, Some(1), Some(1)),
        ];
        let none = HashSet::new();
        let fin = |p: &Pod| pod_finish_time(p, T0);
        let delayed = delayed_failed_pods(&j, &pods, &none, fin);
        let got = index_failures(&j, &delayed, &[Some(0), Some(1), Some(2)]);
        assert_eq!(got.get(&0), Some(&(3, 0)));
        assert_eq!(got.get(&1), Some(&(2, 0)));
        assert_eq!(got.get(&2), None);
        j.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
            rules: Some(vec![PodFailurePolicyRule {
                action: "Ignore".to_owned(),
                on_exit_codes: None,
                on_pod_conditions: Vec::new(),
                ..PodFailurePolicyRule::default()
            }]),
        }));
        // A policy implies `podReplacementPolicy: Failed`: the deleting
        // Running pod is not failed; nothing matches the empty rule.
        let pods = vec![
            pods[0].clone(),
            with_ann(&pods[1], JOB_INDEX_IGNORED_FAILURE_COUNT, "4"),
        ];
        let delayed = delayed_failed_pods(&j, &pods, &none, fin);
        let got = index_failures(&j, &delayed, &[Some(0), Some(1)]);
        assert_eq!(got.get(&0), None);
        assert_eq!(got.get(&1), Some(&(2, 4)));
    }

    /// Astra R4 P1-3: an UNTRACKED failed pod (tracking finalizer already
    /// stripped, e.g. a controller scale-down victim kept visible by another
    /// finalizer) or one whose removal is in flight is never a predecessor:
    /// the index's replacement starts from zero instead of inheriting a
    /// failure that never happened.
    #[test]
    fn untracked_pods_are_never_index_predecessors() {
        let mut j = Job::default();
        j.spec.completions = Some(2);
        j.spec.completion_mode = Some("Indexed".to_owned());
        j.spec.backoff_limit_per_index = Some(1);
        let mut victim = (*pod_at("v", phase::RUNNING, Some(0), Some(0))).clone();
        victim.metadata.deletion_timestamp = Some(T0);
        victim.metadata.finalizers = vec!["example.com/hold".to_owned()];
        let removing_pod = pod_at("r", phase::FAILED, Some(1), Some(0));
        let pods = vec![Arc::new(victim), removing_pod];
        let removing: HashSet<String> = ["r".to_owned()].into();
        let fin = |p: &Pod| pod_finish_time(p, T0);
        let delayed = delayed_failed_pods(&j, &pods, &removing, fin);
        assert!(delayed.is_empty(), "{:?}", delayed.keys());
        assert!(index_failures(&j, &delayed, &[Some(0), Some(1)]).is_empty());
    }

    /// Astra R4 P1-5: finalize-only removals (policy-`Ignore`d failures)
    /// count toward the per-sync cap too: 600 of them drain as 500 + 100.
    #[test]
    fn classify_caps_finalize_only_removals_per_sync() {
        let mut j = Job::default();
        j.spec.completions = Some(1);
        j.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
            rules: Some(vec![PodFailurePolicyRule {
                action: "Ignore".to_owned(),
                on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
                    container_name: None,
                    operator: "In".to_owned(),
                    values: Some(vec![42]),
                })),
                on_pod_conditions: Vec::new(),
                ..PodFailurePolicyRule::default()
            }]),
        }));
        let pods: Vec<Arc<PodObj>> = (0..600)
            .map(|i| {
                let mut p = (*pod_at(&format!("p{i}"), phase::FAILED, None, None)).clone();
                p.status.container_statuses = vec![ContainerStatus {
                    name: "c".to_owned(),
                    state: ContainerState {
                        terminated: Some(Box::new(ContainerStateTerminated {
                            exit_code: 42,
                            ..ContainerStateTerminated::default()
                        })),
                        ..ContainerState::default()
                    },
                    ..ContainerStatus::default()
                }];
                Arc::new(p)
            })
            .collect();
        let none = HashSet::new();
        let empty = IndexSet::default();
        let run = |removing: &HashSet<String>| {
            classify(
                MAX_UNCOUNTED_PODS,
                &j,
                &pods,
                &UncountedTerminatedPods::default(),
                removing,
                &none,
                &empty,
                &empty,
            )
        };
        let first = run(&none);
        assert_eq!(first.finalize_only.len(), MAX_UNCOUNTED_PODS);
        assert!(first.failed.is_empty());
        assert!(first.truncated, "the remainder needs a requeue");
        let gone: HashSet<String> = first.finalize_only.iter().cloned().collect();
        let second = run(&gone);
        assert_eq!(second.finalize_only.len(), 100);
        assert!(!second.truncated);
    }

    fn sidecar_pod(main_at: Time, sidecar: Option<(Time, i32)>) -> Pod {
        let term = |name: &str, t: Time, restarts: i32| ContainerStatus {
            name: name.to_owned(),
            restart_count: restarts,
            state: ContainerState {
                terminated: Some(Box::new(ContainerStateTerminated {
                    finished_at: t,
                    ..ContainerStateTerminated::default()
                })),
                ..ContainerState::default()
            },
            ..ContainerStatus::default()
        };
        let mut p = pod_at("s", phase::FAILED, Some(0), Some(0)).0.clone();
        p.spec.init_containers = vec![
            rk_api_core::Container {
                name: "init".to_owned(),
                ..rk_api_core::Container::default()
            },
            rk_api_core::Container {
                name: "sidecar".to_owned(),
                restart_policy: Some("Always".to_owned()),
                ..rk_api_core::Container::default()
            },
        ];
        p.status.container_statuses = vec![term("main", main_at, 0)];
        if let Some((t, restarts)) = sidecar {
            // A plain init container finished long before: never counted.
            p.status.init_container_statuses = vec![
                term("init", Time::from_unix_seconds(1), 9),
                term("sidecar", t, restarts),
            ];
        }
        p
    }

    /// Astra R4 P1-6 (upstream v1.37 `backoff_utils.go`
    /// `getFinishTimeFromContainers`): a restartable sidecar init container
    /// finishing after the main container moves the finish time — the 10s
    /// index backoff runs from the sidecar's `finishedAt`.
    #[test]
    fn sidecar_finish_time_drives_the_index_backoff() {
        let now = T0;
        let main = Time::from_unix_seconds(1_000_000 - 60);
        let p = sidecar_pod(main, Some((now, 0)));
        assert_eq!(pod_finish_time(&p, now), now);
        assert_eq!(index_backoff_remaining(&p, now), Duration::from_secs(10));
        // Without the sidecar the 60s-old main container rules (elapsed).
        let p = sidecar_pod(main, None);
        assert_eq!(index_backoff_remaining(&p, now), Duration::ZERO);
        // A sidecar that has not terminated: no container finish time.
        let mut p = sidecar_pod(main, Some((now, 0)));
        if let Some(s) = p.status.init_container_statuses.get_mut(1) {
            s.state.terminated = None;
        }
        assert_eq!(containers_finish_time(&p), None);
    }

    /// Astra R4 P1-7: a failed pod carrying NO supported timestamp backs
    /// off from its FIRST observation (kept per Job, by UID), so repeated
    /// wake-ups do not restart the wait; pruned once it is gone.
    #[test]
    fn timestamp_less_failed_pod_backoff_elapses_from_first_observation() {
        let mut j = Job::default();
        j.spec.completions = Some(1);
        j.spec.completion_mode = Some("Indexed".to_owned());
        j.spec.backoff_limit_per_index = Some(3);
        let bare = pod_at("bare", phase::FAILED, Some(0), Some(0));
        assert_eq!(persisted_finish_time(&bare), None);
        let pods = vec![Arc::clone(&bare)];
        let key = ObjectKey::namespaced("ns", "j");
        let seen = FirstSeen::default();
        let at = |s: i64| Time::from_unix_seconds(1_000_000 + s);
        let wait = |now: Time| {
            let m = seen.observe(&key, &j, &pods, now);
            index_backoff_since(&bare, finish_time_seen(&bare, &m, now), now)
        };
        assert_eq!(wait(at(0)), Duration::from_secs(10));
        assert_eq!(wait(at(4)), Duration::from_secs(6));
        assert_eq!(wait(at(11)), Duration::ZERO, "backoff must elapse");
        // Pruned when the pod is no longer a timestamp-less failed pod.
        assert!(seen.observe(&key, &j, &[], at(12)).is_empty());
        assert_eq!(wait(at(13)), Duration::from_secs(10));
        seen.forget(&key);
        assert!(seen.with(|m| m.is_empty()));
    }

    /// Astra R3 P1-10: upstream `ActivePods` — a newly Ready pod goes before
    /// long-Ready ones, whatever the node crowding.
    #[test]
    fn active_pods_order_follows_upstream() {
        let mk = |name: &str, node: &str, phase_: &str, ready_at: Option<i64>| {
            let mut p = (*pod_at(name, phase_, None, None)).clone();
            node.clone_into(&mut p.spec.node_name);
            if let Some(t) = ready_at {
                p.status.conditions = vec![rk_api_core::PodCondition {
                    type_: "Ready".to_owned(),
                    status: "True".to_owned(),
                    last_transition_time: Time::from_unix_seconds(t),
                    ..rk_api_core::PodCondition::default()
                }];
            }
            Arc::new(p)
        };
        let old_a1 = mk("a1", "node-a", phase::RUNNING, Some(100));
        let old_a2 = mk("a2", "node-a", phase::RUNNING, Some(100));
        let new_b = mk("b", "node-b", phase::RUNNING, Some(5_000));
        let pending = mk("p", "node-b", phase::PENDING, None);
        let unassigned = mk("u", "", phase::RUNNING, None);
        let running_unready = mk("r", "node-a", phase::RUNNING, None);
        let all = vec![
            Arc::clone(&old_a1),
            Arc::clone(&new_b),
            Arc::clone(&old_a2),
            Arc::clone(&running_unready),
            Arc::clone(&pending),
            Arc::clone(&unassigned),
        ];
        let order: Vec<String> = active_pods_for_removal(&all, all.len())
            .iter()
            .map(|p| p.metadata.uid.clone())
            .collect();
        assert_eq!(order, ["u", "p", "r", "b", "a1", "a2"]);
        assert_eq!(
            active_pods_for_removal(&[old_a1, old_a2, Arc::clone(&new_b)], 1)[0]
                .metadata
                .uid,
            "b"
        );
    }

    /// Astra R4 P1-8 (upstream v1.37 `controller_utils.go`
    /// `compareMaxContainerRestarts`): on a regular-restart tie, more
    /// sidecar restarts go first — before the creation-time rank.
    #[test]
    fn sidecar_restarts_rank_before_creation_time() {
        let mk = |name: &str, created: i64, sidecar_restarts: i32| {
            let mut p = sidecar_pod(T0, Some((T0, sidecar_restarts)));
            p.metadata.uid = name.to_owned();
            p.metadata.creation_timestamp = Time::from_unix_seconds(created);
            p.status.phase = phase::RUNNING.to_owned();
            "node".clone_into(&mut p.spec.node_name);
            Arc::new(Kube::new(p))
        };
        let old_crashing = mk("old", 100, 5);
        let new_healthy = mk("new", 200, 0);
        let pick =
            active_pods_for_removal(&[Arc::clone(&new_healthy), Arc::clone(&old_crashing)], 1);
        assert_eq!(pick[0].metadata.uid, "old");
        assert!(active_pods_less(&old_crashing, &new_healthy));
        // Equal sidecar restarts: newer first, as before.
        let old_ok = mk("old", 100, 0);
        assert!(active_pods_less(&new_healthy, &old_ok));
    }

    /// Astra R3 P1-5: one live ownership check for every orphan path.
    #[test]
    fn live_job_keeps_only_its_own_unfinished_or_managed_pods() {
        let mut live = Job::default();
        live.metadata.uid = "new".to_owned();
        assert!(live_job_keeps(Some(&live), "new"));
        assert!(!live_job_keeps(Some(&live), "old"));
        assert!(!live_job_keeps(None, "new"));
        let mut deleting = live.clone();
        deleting.metadata.deletion_timestamp = Some(T0);
        assert!(!live_job_keeps(Some(&deleting), "new"));
        let mut managed = deleting;
        managed.spec.managed_by = Some("example.com/other".to_owned());
        assert!(live_job_keeps(Some(&managed), "new"));
        let mut done = live;
        set_job_condition(&mut done.status, COMPLETE, "True", "x", "x", T0);
        assert!(!live_job_keeps(Some(&done), "new"));
    }

    #[test]
    fn pod_backoff_doubles_to_ten_minutes_and_resets() {
        let clock = rk_controller_runtime::ManualRuntimeClock::paused();
        let rc = rk_controller_runtime::RuntimeClock::Manual(Arc::clone(&clock));
        let b = PodBackoff::default();
        let key = ObjectKey::namespaced("ns", "j");
        let t0 = rc.now_monotonic();
        assert_eq!(b.remaining(&key, t0), Duration::ZERO);
        b.record(&key, 1, 0, 1, t0);
        assert_eq!(b.remaining(&key, t0), Duration::from_secs(10));
        b.record(&key, 1, 0, 1, t0);
        assert_eq!(b.remaining(&key, t0), Duration::from_secs(20));
        for _ in 0..20 {
            b.record(&key, 1, 0, 1, t0);
        }
        assert_eq!(b.remaining(&key, t0), MAX_POD_FAILURE_BACKOFF);
        clock.advance(Duration::from_secs(599));
        assert_eq!(
            b.remaining(&key, rc.now_monotonic()),
            Duration::from_secs(1)
        );
        // A success resets.
        b.record(&key, 1, 1, 0, t0);
        assert_eq!(b.remaining(&key, t0), Duration::ZERO);
        // A spec (generation) change resets.
        b.record(&key, 1, 0, 3, t0);
        assert_eq!(b.remaining(&key, t0), Duration::from_secs(40));
        b.record(&key, 2, 0, 0, t0);
        assert_eq!(b.remaining(&key, t0), Duration::ZERO);
        b.record(&key, 2, 0, 1, t0);
        b.forget(&key);
        assert!(b.with(|m| m.is_empty()));
    }

    #[test]
    fn managed_by_and_replacement_policy() {
        let mut j = Job::default();
        assert!(!is_externally_managed(&j));
        j.spec.managed_by = Some(JOB_CONTROLLER_NAME.to_owned());
        assert!(!is_externally_managed(&j));
        j.spec.managed_by = Some("example.com/other".to_owned());
        assert!(is_externally_managed(&j));
        assert!(!only_replace_failed(&j));
        j.spec.pod_replacement_policy = Some("Failed".to_owned());
        assert!(only_replace_failed(&j));
        let mut p = Pod::default();
        p.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1));
        p.status.phase = "Running".to_owned();
        // Terminating is not failed when only Failed pods are replaced.
        assert!(!is_pod_failed(&p, &j));
        j.spec.pod_replacement_policy = Some("TerminatingOrFailed".to_owned());
        assert!(is_pod_failed(&p, &j));
    }

    #[test]
    fn success_policy_rules() {
        let mut j = Job::default();
        j.spec.completions = Some(10);
        let rule = |idx: Option<&str>, count: Option<i32>| rk_api_batch::SuccessPolicyRule {
            succeeded_indexes: idx.map(str::to_owned),
            succeeded_count: count,
        };
        let done = IndexSet::parse("0-2,5", 10);
        let with = |r| {
            let mut j = j.clone();
            j.spec.success_policy = Some(Box::new(rk_api_batch::SuccessPolicy {
                rules: Some(vec![r]),
            }));
            j
        };
        assert!(!success_policy_met(&j, &done));
        assert!(success_policy_met(&with(rule(Some("0-2"), None)), &done));
        assert!(!success_policy_met(&with(rule(Some("0-3"), None)), &done));
        assert!(success_policy_met(&with(rule(Some("1-6"), Some(3))), &done));
        assert!(!success_policy_met(
            &with(rule(Some("1-6"), Some(4))),
            &done
        ));
        assert!(success_policy_met(&with(rule(None, Some(4))), &done));
        assert!(!success_policy_met(&with(rule(None, Some(5))), &done));
        // Astra R2 P2-2: the index of the FIRST matching rule.
        let mut multi = j.clone();
        multi.spec.success_policy = Some(Box::new(rk_api_batch::SuccessPolicy {
            rules: Some(vec![
                rule(Some("0-3"), None),
                rule(None, Some(9)),
                rule(Some("5"), None),
                rule(Some("0-2"), None),
            ]),
        }));
        assert_eq!(success_policy_match(&multi, &done), Some(2));
        assert_eq!(success_policy_match(&j, &done), None);
    }

    #[test]
    fn pod_failure_policy_matches_exit_codes() {
        let policy = PodFailurePolicy {
            rules: Some(vec![
                PodFailurePolicyRule {
                    action: "Ignore".to_owned(),
                    on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
                        container_name: None,
                        operator: "In".to_owned(),
                        values: Some(vec![42]),
                    })),
                    on_pod_conditions: Vec::new(),
                    ..PodFailurePolicyRule::default()
                },
                PodFailurePolicyRule {
                    action: "FailJob".to_owned(),
                    on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
                        container_name: None,
                        operator: "NotIn".to_owned(),
                        values: Some(vec![1]),
                    })),
                    on_pod_conditions: Vec::new(),
                    ..PodFailurePolicyRule::default()
                },
            ]),
        };
        let pod = |code: i32| {
            let mut p = Pod::default();
            p.status.container_statuses = vec![ContainerStatus {
                name: "c".to_owned(),
                state: ContainerState {
                    terminated: Some(Box::new(ContainerStateTerminated {
                        exit_code: code,
                        ..ContainerStateTerminated::default()
                    })),
                    ..ContainerState::default()
                },
                ..ContainerStatus::default()
            }];
            p
        };
        assert_eq!(match_pod_failure_policy(&policy, &pod(42)), Some("Ignore"));
        assert_eq!(match_pod_failure_policy(&policy, &pod(3)), Some("FailJob"));
        assert_eq!(match_pod_failure_policy(&policy, &pod(1)), None);
    }

    #[test]
    fn condition_false_is_only_written_over_an_existing_one() {
        let mut st = JobStatus::default();
        let t = Time::from_unix_seconds(5);
        assert!(!set_job_condition(
            &mut st,
            SUSPENDED,
            "False",
            "JobResumed",
            "x",
            t
        ));
        assert!(st.conditions.is_empty());
        assert!(set_job_condition(
            &mut st,
            SUSPENDED,
            "True",
            "JobSuspended",
            "y",
            t
        ));
        assert!(!set_job_condition(
            &mut st,
            SUSPENDED,
            "True",
            "JobSuspended",
            "y",
            t
        ));
        assert!(set_job_condition(
            &mut st,
            SUSPENDED,
            "False",
            "JobResumed",
            "x",
            t
        ));
    }

    #[test]
    fn own_writes_overlay_only_newer_same_uid_and_drops_when_caught_up() {
        let mk = |uid: &str, rv: &str| {
            let mut j = Job::default();
            j.metadata.namespace = "ns".to_owned();
            j.metadata.name = "j".to_owned();
            j.metadata.uid = uid.to_owned();
            j.metadata.resource_version = rv.to_owned();
            Arc::new(Kube::new(j))
        };
        let key = ObjectKey::namespaced("ns", "j");
        let w = OwnWrites::default();
        let stale = mk("u", "5");
        assert!(Arc::ptr_eq(&w.freshest(&key, Arc::clone(&stale)), &stale));
        w.record(&mk("u", "7"));
        let got = w.freshest(&key, Arc::clone(&stale));
        assert_eq!(got.metadata.resource_version, "7");
        // A different UID (recreated Job) never sees the old write.
        let other = mk("v", "6");
        assert!(Arc::ptr_eq(&w.freshest(&key, Arc::clone(&other)), &other));
        assert!(w.with(|m| m.is_empty()));
        // Caught up (equal or newer) drops the entry.
        w.record(&mk("u", "7"));
        let fresh = mk("u", "7");
        assert!(Arc::ptr_eq(&w.freshest(&key, Arc::clone(&fresh)), &fresh));
        assert!(w.with(|m| m.is_empty()));
        // Opaque RVs are never ordered: the cache wins.
        w.record(&mk("u", "b"));
        let opaque = mk("u", "a");
        assert!(Arc::ptr_eq(&w.freshest(&key, Arc::clone(&opaque)), &opaque));
        w.record(&mk("u", "9"));
        w.forget(&key);
        assert!(w.with(|m| m.is_empty()));
        w.record(&mk("u", "9"));
        w.clear();
        assert!(w.with(|m| m.is_empty()));
    }
}
