//! Pure helpers ported from upstream
//! `pkg/controller/deployment/util/deployment_util.go` and
//! `pkg/controller/deployment/sync.go` (no I/O).

use core::cmp::Ordering;
use std::collections::BTreeMap;

use rk_api_apps::{Deployment, DeploymentCondition, DeploymentStatus, ReplicaSet};
use rk_api_core::PodTemplateSpec;
use rk_api_meta::{LabelSelector, ObjectMeta, Time};

use crate::util::scaled_value_from_int_or_percent;

/// `pod-template-hash` label key (`apps.DefaultDeploymentUniqueLabelKey`).
pub const POD_TEMPLATE_HASH_LABEL: &str = "pod-template-hash";
/// `deployment.kubernetes.io/revision`.
pub const REVISION_ANNOTATION: &str = "deployment.kubernetes.io/revision";
/// `deployment.kubernetes.io/revision-history`.
pub const REVISION_HISTORY_ANNOTATION: &str = "deployment.kubernetes.io/revision-history";
/// `deployment.kubernetes.io/desired-replicas`.
pub const DESIRED_REPLICAS_ANNOTATION: &str = "deployment.kubernetes.io/desired-replicas";
/// `deployment.kubernetes.io/max-replicas`.
pub const MAX_REPLICAS_ANNOTATION: &str = "deployment.kubernetes.io/max-replicas";
/// `deprecated.deployment.rollback.to` (upstream rollback trigger annotation).
pub const ROLLBACK_TO_ANNOTATION: &str = "deprecated.deployment.rollback.to";
/// `kubectl.kubernetes.io/last-applied-configuration`.
const LAST_APPLIED_ANNOTATION: &str = "kubectl.kubernetes.io/last-applied-configuration";
/// Upstream cap on `revision-history` annotation length.
pub const MAX_REV_HISTORY_LENGTH_IN_CHARS: usize = 2000;

/// `RollingUpdate` strategy type.
pub const ROLLING_UPDATE: &str = "RollingUpdate";
/// `Recreate` strategy type.
pub const RECREATE: &str = "Recreate";

/// Condition types.
pub mod cond {
    /// `Available`.
    pub const AVAILABLE: &str = "Available";
    /// `Progressing`.
    pub const PROGRESSING: &str = "Progressing";
    /// `ReplicaFailure`.
    pub const REPLICA_FAILURE: &str = "ReplicaFailure";
}

/// Condition reasons (`deployment_util.go`).
pub mod reason {
    /// `ReplicaSetUpdated`.
    pub const RS_UPDATED: &str = "ReplicaSetUpdated";
    /// `FailedRSCreate`.
    pub const FAILED_RS_CREATE: &str = "FailedRSCreate";
    /// `NewReplicaSetCreated`.
    pub const NEW_RS: &str = "NewReplicaSetCreated";
    /// `FoundNewReplicaSet`.
    pub const FOUND_NEW_RS: &str = "FoundNewReplicaSet";
    /// `NewReplicaSetAvailable`.
    pub const NEW_RS_AVAILABLE: &str = "NewReplicaSetAvailable";
    /// `ProgressDeadlineExceeded`.
    pub const TIMED_OUT: &str = "ProgressDeadlineExceeded";
    /// `DeploymentPaused`.
    pub const PAUSED: &str = "DeploymentPaused";
    /// `DeploymentResumed`.
    pub const RESUMED: &str = "DeploymentResumed";
    /// `MinimumReplicasAvailable`.
    pub const MIN_AVAILABLE: &str = "MinimumReplicasAvailable";
    /// `MinimumReplicasUnavailable`.
    pub const MIN_UNAVAILABLE: &str = "MinimumReplicasUnavailable";
}

/// Effective `spec.replicas` (`1` when unset).
#[must_use]
pub fn d_replicas(d: &Deployment) -> i32 {
    d.spec.replicas.unwrap_or(1)
}

/// Effective `spec.replicas` of a `ReplicaSet` (`1` when unset).
#[must_use]
pub fn rs_spec_replicas(rs: &ReplicaSet) -> i32 {
    rs.spec.replicas.unwrap_or(1)
}

/// `true` unless the strategy is explicitly `Recreate` (apps/v1 default).
#[must_use]
pub fn is_rolling_update(d: &Deployment) -> bool {
    d.spec.strategy.type_ != RECREATE
}

/// Effective `revisionHistoryLimit` (apps/v1 default `10`).
#[must_use]
pub fn revision_history_limit(d: &Deployment) -> i32 {
    d.spec.revision_history_limit.unwrap_or(10)
}

/// Effective `progressDeadlineSeconds` (apps/v1 default `600`; `MaxInt32`
/// disables progress checks).
#[must_use]
pub fn progress_deadline(d: &Deployment) -> Option<i32> {
    match d.spec.progress_deadline_seconds.unwrap_or(600) {
        i32::MAX => None,
        v => Some(v),
    }
}

/// `ResolveFenceposts(maxSurge, maxUnavailable, desired)` with apps/v1
/// `25%`/`25%` defaults for unset values.
#[must_use]
pub fn resolve_fenceposts(d: &Deployment) -> (i32, i32) {
    let desired = d_replicas(d);
    let ru = d.spec.strategy.rolling_update.as_deref();
    let default = rk_api_meta::IntOrString::from("25%");
    let surge_v = ru.and_then(|r| r.max_surge.as_ref()).unwrap_or(&default);
    let unavail_v = ru
        .and_then(|r| r.max_unavailable.as_ref())
        .unwrap_or(&default);
    let surge = scaled_value_from_int_or_percent(Some(surge_v), desired, true).unwrap_or(0);
    let mut unavailable =
        scaled_value_from_int_or_percent(Some(unavail_v), desired, false).unwrap_or(0);
    if surge == 0 && unavailable == 0 {
        unavailable = 1;
    }
    (surge.max(0), unavailable.max(0))
}

/// `MaxSurge(d)`.
#[must_use]
pub fn max_surge(d: &Deployment) -> i32 {
    if !is_rolling_update(d) {
        return 0;
    }
    resolve_fenceposts(d).0
}

/// `MaxUnavailable(d)`.
#[must_use]
pub fn max_unavailable(d: &Deployment) -> i32 {
    if !is_rolling_update(d) || d_replicas(d) == 0 {
        return 0;
    }
    resolve_fenceposts(d).1.min(d_replicas(d))
}

fn annotation_i32(rs: &ReplicaSet, key: &str) -> Option<i32> {
    rs.metadata.annotation(key).and_then(|v| v.parse().ok())
}

/// `Revision(rs)` (`0` when unset / unparsable).
#[must_use]
pub fn revision(rs: &ReplicaSet) -> i64 {
    rs.metadata
        .annotation(REVISION_ANNOTATION)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// `MaxRevision(allRSs)`.
#[must_use]
pub fn max_revision<'a>(rss: impl IntoIterator<Item = &'a ReplicaSet>) -> i64 {
    rss.into_iter().map(revision).max().unwrap_or(0)
}

/// `LastRevision(allRSs)`: the second-highest revision.
#[must_use]
pub fn last_revision<'a>(rss: impl IntoIterator<Item = &'a ReplicaSet>) -> i64 {
    let (mut max, mut sec) = (0i64, 0i64);
    for rs in rss {
        let v = revision(rs);
        if v >= max {
            sec = max;
            max = v;
        } else if v > sec {
            sec = v;
        }
    }
    sec
}

/// `GetDesiredReplicasAnnotation(rs)`.
#[must_use]
pub fn desired_replicas_annotation(rs: &ReplicaSet) -> Option<i32> {
    annotation_i32(rs, DESIRED_REPLICAS_ANNOTATION)
}

/// `getMaxReplicasAnnotation(rs)`.
#[must_use]
pub fn max_replicas_annotation(rs: &ReplicaSet) -> Option<i32> {
    annotation_i32(rs, MAX_REPLICAS_ANNOTATION)
}

/// `SetReplicasAnnotations(rs, desired, max)`; returns `true` if changed.
pub fn set_replicas_annotations(rs: &mut ReplicaSet, desired: i32, max: i32) -> bool {
    let ann = rs.metadata.annotations.get_or_insert_with(BTreeMap::new);
    let mut changed = false;
    for (k, v) in [
        (DESIRED_REPLICAS_ANNOTATION, desired),
        (MAX_REPLICAS_ANNOTATION, max),
    ] {
        let s = v.to_string();
        if ann.get(k) != Some(&s) {
            ann.insert(k.to_owned(), s);
            changed = true;
        }
    }
    changed
}

/// `ReplicasAnnotationsNeedUpdate(rs, desired, max)`.
#[must_use]
pub fn replicas_annotations_need_update(rs: &ReplicaSet, desired: i32, max: i32) -> bool {
    desired_replicas_annotation(rs) != Some(desired) || max_replicas_annotation(rs) != Some(max)
}

fn skip_copy_annotation(key: &str) -> bool {
    matches!(
        key,
        LAST_APPLIED_ANNOTATION
            | REVISION_ANNOTATION
            | REVISION_HISTORY_ANNOTATION
            | DESIRED_REPLICAS_ANNOTATION
            | MAX_REPLICAS_ANNOTATION
            | ROLLBACK_TO_ANNOTATION
            // Managed on Pods and ReplicaSets by the workload scheduling
            // integration; never copied from a Deployment (v1.38).
            | "scheduling.k8s.io/workload-name"
            | "scheduling.k8s.io/group-template-name"
            | "scheduling.k8s.io/parent-compositepodgroup"
    )
}

/// `copyDeploymentAnnotationsToReplicaSet`; returns `true` if changed.
pub fn copy_deployment_annotations_to_rs(d: &Deployment, rs: &mut ReplicaSet) -> bool {
    let Some(src) = d.metadata.annotations.as_ref() else {
        return false;
    };
    let dst = rs.metadata.annotations.get_or_insert_with(BTreeMap::new);
    let mut changed = false;
    for (k, v) in src {
        if skip_copy_annotation(k) || dst.get(k) == Some(v) {
            continue;
        }
        dst.insert(k.clone(), v.clone());
        changed = true;
    }
    changed
}

/// `SetDeploymentAnnotationsTo(d, rs)` used by rollback: copies the rollback
/// target's non-skipped annotations back onto the Deployment.
pub fn set_deployment_annotations_to(d: &mut Deployment, rs: &ReplicaSet) {
    let mut out: BTreeMap<String, String> = d
        .metadata
        .annotations
        .as_ref()
        .map(|a| {
            a.iter()
                .filter(|(k, _)| skip_copy_annotation(k))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    for (k, v) in rs.metadata.annotations.iter().flatten() {
        if !skip_copy_annotation(k) {
            out.insert(k.clone(), v.clone());
        }
    }
    d.metadata.annotations = Some(out);
}

/// `SetNewReplicaSetAnnotations`; returns `true` if `rs` annotations changed.
pub fn set_new_rs_annotations(
    d: &Deployment,
    rs: &mut ReplicaSet,
    new_revision: i64,
    exists: bool,
    max_surge_v: i32,
) -> bool {
    let mut changed = copy_deployment_annotations_to_rs(d, rs);
    let ann = rs.metadata.annotations.get_or_insert_with(BTreeMap::new);
    let old_raw = ann.get(REVISION_ANNOTATION).cloned();
    let old = match old_raw.as_deref() {
        None | Some("") => 0,
        Some(v) => match v.parse::<i64>() {
            Ok(n) => n,
            Err(_) => return false,
        },
    };
    if old < new_revision {
        ann.insert(REVISION_ANNOTATION.to_owned(), new_revision.to_string());
        changed = true;
        if let Some(prev) = old_raw.filter(|v| !v.is_empty()) {
            let history = ann
                .get(REVISION_HISTORY_ANNOTATION)
                .filter(|h| !h.is_empty())
                .map_or_else(|| prev.clone(), |h| format!("{h},{prev}"));
            let mut parts: Vec<&str> = history.split(',').collect();
            while parts.iter().map(|p| p.len() + 1).sum::<usize>() > MAX_REV_HISTORY_LENGTH_IN_CHARS
                && parts.len() > 1
            {
                parts.drain(..1);
            }
            ann.insert(REVISION_HISTORY_ANNOTATION.to_owned(), parts.join(","));
        }
    }
    if !exists {
        let desired = d_replicas(d);
        if set_replicas_annotations(rs, desired, desired.saturating_add(max_surge_v)) {
            changed = true;
        }
    }
    changed
}

/// Zero-allocation check for whether [`set_new_rs_annotations`] with
/// `exists = true` could mutate `rs` (or hits an unparsable revision
/// annotation and needs the slow path).
#[must_use]
pub(crate) fn existing_new_rs_annotations_need_update(
    d: &Deployment,
    rs: &ReplicaSet,
    new_revision: i64,
) -> bool {
    let old = match rs.metadata.annotation(REVISION_ANNOTATION) {
        None | Some("") => 0,
        Some(v) => match v.parse::<i64>() {
            Ok(n) => n,
            Err(_) => return true,
        },
    };
    if old < new_revision {
        return true;
    }
    let Some(src) = d.metadata.annotations.as_ref() else {
        return false;
    };
    let dst = rs.metadata.annotations.as_ref();
    src.iter()
        .any(|(k, v)| !skip_copy_annotation(k) && dst.and_then(|m| m.get(k)) != Some(v))
}

/// Removes the `pod-template-hash` label from a template clone.
#[must_use]
pub fn strip_hash(template: &PodTemplateSpec) -> PodTemplateSpec {
    let mut t = template.clone();
    if let Some(labels) = t.metadata.labels.as_mut() {
        labels.remove(POD_TEMPLATE_HASH_LABEL);
        if labels.is_empty() {
            t.metadata.labels = None;
        }
    }
    t
}

/// Compares two label maps ignoring `pod-template-hash` and treating `None`,
/// `Some({})`, and `Some({"pod-template-hash": _})` as equal (matching
/// [`strip_hash`]).
fn labels_equal_ignore_hash(
    a: Option<&BTreeMap<String, String>>,
    b: Option<&BTreeMap<String, String>>,
) -> bool {
    let ia = a
        .into_iter()
        .flatten()
        .filter(|(k, _)| k.as_str() != POD_TEMPLATE_HASH_LABEL);
    let ib = b
        .into_iter()
        .flatten()
        .filter(|(k, _)| k.as_str() != POD_TEMPLATE_HASH_LABEL);
    ia.eq(ib)
}

/// `EqualIgnoreHash(t1, t2)` without cloning either template.
#[must_use]
pub fn equal_ignore_hash(t1: &PodTemplateSpec, t2: &PodTemplateSpec) -> bool {
    let PodTemplateSpec {
        metadata: m1,
        spec: s1,
    } = t1;
    let PodTemplateSpec {
        metadata: m2,
        spec: s2,
    } = t2;
    if s1 != s2 {
        return false;
    }
    let ObjectMeta {
        name: n1,
        generate_name: gn1,
        namespace: ns1,
        self_link: sl1,
        uid: u1,
        resource_version: rv1,
        generation: g1,
        creation_timestamp: ct1,
        deletion_timestamp: dt1,
        deletion_grace_period_seconds: dgp1,
        labels: l1,
        annotations: a1,
        owner_references: or1,
        finalizers: f1,
        managed_fields: mf1,
    } = m1;
    let ObjectMeta {
        name: n2,
        generate_name: gn2,
        namespace: ns2,
        self_link: sl2,
        uid: u2,
        resource_version: rv2,
        generation: g2,
        creation_timestamp: ct2,
        deletion_timestamp: dt2,
        deletion_grace_period_seconds: dgp2,
        labels: l2,
        annotations: a2,
        owner_references: or2,
        finalizers: f2,
        managed_fields: mf2,
    } = m2;
    n1 == n2
        && gn1 == gn2
        && ns1 == ns2
        && sl1 == sl2
        && u1 == u2
        && rv1 == rv2
        && g1 == g2
        && ct1 == ct2
        && dt1 == dt2
        && dgp1 == dgp2
        && labels_equal_ignore_hash(l1.as_ref(), l2.as_ref())
        && a1 == a2
        && or1 == or2
        && f1 == f2
        && mf1 == mf2
}

/// `CloneSelectorAndAddLabel(selector, key, value)`.
#[must_use]
pub fn selector_with_label(sel: Option<&LabelSelector>, key: &str, value: &str) -> LabelSelector {
    let mut s = sel.cloned().unwrap_or_default();
    s.match_labels
        .get_or_insert_with(BTreeMap::new)
        .insert(key.to_owned(), value.to_owned());
    s
}

/// Sort key: `ReplicaSetsByCreationTimestamp` (oldest first, name tiebreak).
#[must_use]
pub fn by_creation(a: &ReplicaSet, b: &ReplicaSet) -> Ordering {
    a.metadata
        .creation_timestamp
        .cmp(&b.metadata.creation_timestamp)
        .then_with(|| a.metadata.name.cmp(&b.metadata.name))
}

/// Sort key: `ReplicaSetsByRevision` (ascending revision, creation tiebreak).
#[must_use]
pub fn by_revision(a: &ReplicaSet, b: &ReplicaSet) -> Ordering {
    revision(a)
        .cmp(&revision(b))
        .then_with(|| by_creation(a, b))
}

/// Sort key: `ReplicaSetsBySizeNewer` (larger first; newer first on ties).
#[must_use]
pub fn by_size_newer(a: &ReplicaSet, b: &ReplicaSet) -> Ordering {
    rs_spec_replicas(b)
        .cmp(&rs_spec_replicas(a))
        .then_with(|| by_creation(b, a))
}

/// Sort key: `ReplicaSetsBySizeOlder` (larger first; older first on ties).
#[must_use]
pub fn by_size_older(a: &ReplicaSet, b: &ReplicaSet) -> Ordering {
    rs_spec_replicas(b)
        .cmp(&rs_spec_replicas(a))
        .then_with(|| by_creation(a, b))
}

/// Sum of `spec.replicas` (`GetReplicaCountForReplicaSets`).
#[must_use]
pub fn spec_replica_sum<'a>(rss: impl IntoIterator<Item = &'a ReplicaSet>) -> i32 {
    rss.into_iter().map(rs_spec_replicas).sum()
}

/// Sum of `status.replicas` (`GetActualReplicaCountForReplicaSets`).
#[must_use]
pub fn actual_replica_sum<'a>(rss: impl IntoIterator<Item = &'a ReplicaSet>) -> i32 {
    rss.into_iter().map(|rs| rs.status.replicas).sum()
}

/// Sum of `status.readyReplicas`.
#[must_use]
pub fn ready_replica_sum<'a>(rss: impl IntoIterator<Item = &'a ReplicaSet>) -> i32 {
    rss.into_iter().map(|rs| rs.status.ready_replicas).sum()
}

/// Sum of `status.availableReplicas`.
#[must_use]
pub fn available_replica_sum<'a>(rss: impl IntoIterator<Item = &'a ReplicaSet>) -> i32 {
    rss.into_iter().map(|rs| rs.status.available_replicas).sum()
}

/// `NewRSNewReplicas(d, allRSs, newRS)`.
#[must_use]
pub fn new_rs_new_replicas(d: &Deployment, all: &[&ReplicaSet], new_rs: &ReplicaSet) -> i32 {
    if !is_rolling_update(d) {
        return d_replicas(d);
    }
    let current = spec_replica_sum(all.iter().copied());
    let max_total = d_replicas(d).saturating_add(max_surge(d));
    let new_replicas = rs_spec_replicas(new_rs);
    if current >= max_total {
        return new_replicas;
    }
    let up = (max_total - current).min(d_replicas(d) - new_replicas);
    new_replicas + up
}

/// `IsSaturated(d, rs)`.
#[must_use]
pub fn is_saturated(d: &Deployment, rs: Option<&ReplicaSet>) -> bool {
    let Some(rs) = rs else {
        return false;
    };
    desired_replicas_annotation(rs) == Some(d_replicas(d))
        && rs_spec_replicas(rs) == d_replicas(d)
        && rs.status.available_replicas == d_replicas(d)
}

fn round_div(n: i64, d: i64) -> i64 {
    if d == 0 {
        return 0;
    }
    let (n, d) = if d < 0 { (-n, -d) } else { (n, d) };
    if n >= 0 {
        (2 * n + d) / (2 * d)
    } else {
        -((2 * -n + d) / (2 * d))
    }
}

/// `getReplicaSetFraction(rs, d)` (v1.37 `deployment_util.go`).
///
/// A missing OR zero `max-replicas` annotation falls back to the
/// Deployment's current `status.replicas`; when that is also `0` the fraction
/// is neutral (`0`), never a division by zero or a negative scale-up step.
#[must_use]
pub fn rs_fraction(rs: &ReplicaSet, d: &Deployment) -> i32 {
    if d_replicas(d) == 0 {
        return -rs_spec_replicas(rs);
    }
    let deployment_replicas = i64::from(d_replicas(d)) + i64::from(max_surge(d));
    let annotated = match max_replicas_annotation(rs) {
        Some(v) if v != 0 => v,
        _ => d.status.replicas,
    };
    if annotated == 0 {
        return 0;
    }
    let new_size = round_div(
        i64::from(rs_spec_replicas(rs)) * deployment_replicas,
        i64::from(annotated),
    );
    i32::try_from(new_size - i64::from(rs_spec_replicas(rs))).unwrap_or(0)
}

/// `GetReplicaSetProportion(rs, d, toAdd, added)`.
#[must_use]
pub fn rs_proportion(rs: &ReplicaSet, d: &Deployment, to_add: i32, added: i32) -> i32 {
    if rs_spec_replicas(rs) == 0 || to_add == 0 || to_add == added {
        return 0;
    }
    let fraction = rs_fraction(rs, d);
    let allowed = to_add - added;
    if to_add > 0 {
        fraction.min(allowed)
    } else {
        fraction.max(allowed)
    }
}

/// `GetDeploymentCondition(status, type)`.
#[must_use]
pub fn get_condition<'a>(
    status: &'a DeploymentStatus,
    type_: &str,
) -> Option<&'a DeploymentCondition> {
    status.conditions.iter().find(|c| c.type_ == type_)
}

/// `NewDeploymentCondition`.
#[must_use]
pub fn new_condition(
    type_: &str,
    status: &str,
    reason: &str,
    message: String,
    now: Time,
) -> DeploymentCondition {
    DeploymentCondition {
        type_: type_.to_owned(),
        status: status.to_owned(),
        last_update_time: now,
        last_transition_time: now,
        reason: reason.to_owned(),
        message,
    }
}

/// `SetDeploymentCondition`.
pub fn set_condition(status: &mut DeploymentStatus, mut c: DeploymentCondition) {
    if let Some(cur) = get_condition(status, &c.type_) {
        if cur.status == c.status && cur.reason == c.reason {
            return;
        }
        if cur.status == c.status {
            c.last_transition_time = cur.last_transition_time;
        }
    }
    status.conditions.retain(|x| x.type_ != c.type_);
    status.conditions.push(c);
}

/// `RemoveDeploymentCondition`.
pub fn remove_condition(status: &mut DeploymentStatus, type_: &str) {
    status.conditions.retain(|c| c.type_ != type_);
}

/// `DeploymentComplete(d, newStatus)`.
#[must_use]
pub fn deployment_complete(d: &Deployment, s: &DeploymentStatus) -> bool {
    s.updated_replicas == d_replicas(d)
        && s.replicas == d_replicas(d)
        && s.available_replicas == d_replicas(d)
        && s.observed_generation >= d.metadata.generation
}

/// `DeploymentProgressing(d, newStatus)`.
#[must_use]
pub fn deployment_progressing(d: &Deployment, s: &DeploymentStatus) -> bool {
    let old = &d.status;
    let old_old = old.replicas - old.updated_replicas;
    let new_old = s.replicas - s.updated_replicas;
    s.updated_replicas > old.updated_replicas
        || new_old < old_old
        || s.ready_replicas > old.ready_replicas
        || s.available_replicas > old.available_replicas
}

/// `DeploymentTimedOut(d, newStatus)`.
#[must_use]
pub fn deployment_timed_out(d: &Deployment, s: &DeploymentStatus, now: Time) -> bool {
    let Some(deadline) = progress_deadline(d) else {
        return false;
    };
    let Some(c) = get_condition(s, cond::PROGRESSING) else {
        return false;
    };
    if c.reason == reason::NEW_RS_AVAILABLE {
        return false;
    }
    if c.reason == reason::TIMED_OUT {
        return true;
    }
    crate::util::time_add_secs(c.last_update_time, i64::from(deadline)) < now
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_apps::RollingUpdateDeployment;
    use rk_api_meta::IntOrString;

    fn deployment(replicas: i32, surge: IntOrString, unavailable: IntOrString) -> Deployment {
        let mut d = Deployment::default();
        d.spec.replicas = Some(replicas);
        d.spec.strategy.type_ = ROLLING_UPDATE.to_owned();
        d.spec.strategy.rolling_update = Some(Box::new(RollingUpdateDeployment {
            max_surge: Some(surge),
            max_unavailable: Some(unavailable),
        }));
        d
    }

    #[test]
    fn fenceposts_round_surge_up_and_unavailable_down() {
        let d = deployment(10, "25%".into(), "25%".into());
        assert_eq!(resolve_fenceposts(&d), (3, 2));
        let d = deployment(1, "25%".into(), "25%".into());
        assert_eq!(resolve_fenceposts(&d), (1, 0));
        let d = deployment(3, 0.into(), 0.into());
        assert_eq!(resolve_fenceposts(&d), (0, 1));
        let mut r = Deployment::default();
        r.spec.strategy.type_ = RECREATE.to_owned();
        assert_eq!(max_surge(&r), 0);
        assert_eq!(max_unavailable(&r), 0);
    }

    #[test]
    fn new_rs_replicas_respects_surge() {
        let d = deployment(4, 1.into(), 1.into());
        let mut old = ReplicaSet::default();
        old.spec.replicas = Some(4);
        let mut new = ReplicaSet::default();
        new.spec.replicas = Some(0);
        assert_eq!(new_rs_new_replicas(&d, &[&old, &new], &new), 1);
        old.spec.replicas = Some(3);
        new.spec.replicas = Some(1);
        assert_eq!(new_rs_new_replicas(&d, &[&old, &new], &new), 2);
    }

    #[test]
    fn proportional_fraction_rounds_half_away_from_zero() {
        let mut d = deployment(15, 3.into(), 0.into());
        d.status.replicas = 12;
        let mut rs = ReplicaSet::default();
        rs.spec.replicas = Some(5);
        set_replicas_annotations(&mut rs, 10, 13);
        // 5 * 18 / 13 = 6.92 -> 7 => +2
        assert_eq!(rs_fraction(&rs, &d), 2);
        assert_eq!(rs_proportion(&rs, &d, 5, 0), 2);
        assert_eq!(rs_proportion(&rs, &d, 1, 0), 1);
        assert_eq!(round_div(-5, 2), -3);
        assert_eq!(round_div(5, 2), 3);
    }

    #[test]
    fn zero_max_replicas_annotation_falls_back_and_is_never_negative() {
        let mut d = deployment(10, 0.into(), 0.into());
        let mut rs = ReplicaSet::default();
        rs.spec.replicas = Some(4);
        set_replicas_annotations(&mut rs, 5, 0);
        // Annotation 0 and status.replicas 0: neutral, not -4.
        d.status.replicas = 0;
        assert_eq!(rs_fraction(&rs, &d), 0);
        assert_eq!(rs_proportion(&rs, &d, 5, 0), 0);
        // Annotation 0 falls back to status.replicas (5): 4 * 10 / 5 = 8 => +4.
        d.status.replicas = 5;
        assert_eq!(rs_fraction(&rs, &d), 4);
        // Missing annotation behaves the same.
        let mut bare = ReplicaSet::default();
        bare.spec.replicas = Some(4);
        assert_eq!(rs_fraction(&bare, &d), 4);
    }

    #[test]
    fn revisions_and_history() {
        let d = deployment(1, 1.into(), 0.into());
        let mut rs = ReplicaSet::default();
        assert!(set_new_rs_annotations(&d, &mut rs, 1, false, 1));
        assert_eq!(revision(&rs), 1);
        assert_eq!(desired_replicas_annotation(&rs), Some(1));
        assert_eq!(max_replicas_annotation(&rs), Some(2));
        assert!(!set_new_rs_annotations(&d, &mut rs, 1, true, 1));
        assert!(set_new_rs_annotations(&d, &mut rs, 3, true, 1));
        assert_eq!(revision(&rs), 3);
        assert_eq!(
            rs.metadata.annotation(REVISION_HISTORY_ANNOTATION),
            Some("1")
        );
        let mut a = ReplicaSet::default();
        set_new_rs_annotations(&d, &mut a, 2, false, 1);
        assert_eq!(last_revision([&rs, &a]), 2);
        assert_eq!(max_revision([&rs, &a]), 3);
    }

    #[test]
    fn equal_ignore_hash_matches_strip_hash_across_label_and_metadata_cases() {
        use rk_api_core::Container;
        use rk_api_meta::{FieldsV1, ManagedFieldsEntry, OwnerReference};

        let label_variants: Vec<Option<BTreeMap<String, String>>> = vec![
            None,
            Some(BTreeMap::new()),
            Some(BTreeMap::from([(
                POD_TEMPLATE_HASH_LABEL.to_owned(),
                "abc".to_owned(),
            )])),
            Some(BTreeMap::from([(
                POD_TEMPLATE_HASH_LABEL.to_owned(),
                "xyz".to_owned(),
            )])),
            Some(BTreeMap::from([("app".to_owned(), "web".to_owned())])),
            Some(BTreeMap::from([
                ("app".to_owned(), "web".to_owned()),
                (POD_TEMPLATE_HASH_LABEL.to_owned(), "abc".to_owned()),
            ])),
            Some(BTreeMap::from([
                ("app".to_owned(), "web".to_owned()),
                (POD_TEMPLATE_HASH_LABEL.to_owned(), "xyz".to_owned()),
                ("zone".to_owned(), "a".to_owned()),
            ])),
            Some(BTreeMap::from([
                ("app".to_owned(), "web".to_owned()),
                ("zone".to_owned(), "a".to_owned()),
            ])),
            Some(BTreeMap::from([
                ("app".to_owned(), "api".to_owned()),
                (POD_TEMPLATE_HASH_LABEL.to_owned(), "abc".to_owned()),
            ])),
        ];

        for l1 in &label_variants {
            for l2 in &label_variants {
                let mut t1 = PodTemplateSpec::default();
                let mut t2 = PodTemplateSpec::default();
                t1.metadata.labels.clone_from(l1);
                t2.metadata.labels.clone_from(l2);
                assert_eq!(
                    equal_ignore_hash(&t1, &t2),
                    strip_hash(&t1) == strip_hash(&t2),
                    "mismatch for labels {l1:?} vs {l2:?}"
                );
            }
        }

        // Verify every single ObjectMeta field and spec field breaks equality.
        let mut base = PodTemplateSpec::default();
        base.metadata.labels = Some(BTreeMap::from([
            ("app".to_owned(), "web".to_owned()),
            (POD_TEMPLATE_HASH_LABEL.to_owned(), "h1".to_owned()),
        ]));
        base.spec.containers = Some(vec![Container {
            name: "c".to_owned(),
            image: "nginx:1.27".to_owned(),
            ..Container::default()
        }]);
        let mut with_other_hash = base.clone();
        if let Some(labels) = with_other_hash.metadata.labels.as_mut() {
            labels.insert(POD_TEMPLATE_HASH_LABEL.to_owned(), "h2".to_owned());
        }
        assert!(equal_ignore_hash(&base, &with_other_hash));

        let mutations: Vec<fn(&mut PodTemplateSpec)> = vec![
            |t| t.metadata.name = "n".to_owned(),
            |t| t.metadata.generate_name = "g".to_owned(),
            |t| t.metadata.namespace = "ns".to_owned(),
            |t| t.metadata.self_link = "/s".to_owned(),
            |t| t.metadata.uid = "u".to_owned(),
            |t| t.metadata.resource_version = "1".to_owned(),
            |t| t.metadata.generation = 7,
            |t| t.metadata.creation_timestamp = Time::from_unix_seconds(10),
            |t| t.metadata.deletion_timestamp = Some(Time::from_unix_seconds(20)),
            |t| t.metadata.deletion_grace_period_seconds = Some(30),
            |t| {
                t.metadata.annotations = Some(BTreeMap::from([("k".to_owned(), "v".to_owned())]));
            },
            |t| t.metadata.owner_references.push(OwnerReference::default()),
            |t| t.metadata.finalizers.push("f".to_owned()),
            |t| {
                t.metadata.managed_fields.push(ManagedFieldsEntry {
                    fields_v1: Some(FieldsV1::new(b"{}".to_vec())),
                    ..ManagedFieldsEntry::default()
                });
            },
            |t| {
                if let Some(c) = t.spec.containers.as_mut().and_then(|v| v.first_mut()) {
                    c.image = "nginx:1.28".to_owned();
                }
            },
        ];
        for (idx, mutate) in mutations.iter().enumerate() {
            let mut other = with_other_hash.clone();
            mutate(&mut other);
            assert!(
                !equal_ignore_hash(&base, &other),
                "mutation {idx} was ignored by equal_ignore_hash"
            );
            assert_eq!(
                equal_ignore_hash(&base, &other),
                strip_hash(&base) == strip_hash(&other),
                "mutation {idx} disagreed with strip_hash"
            );
        }
    }

    /// v1.38 `annotationsToSkip`: the workload scheduling annotations stay on
    /// the object they were set on.
    #[test]
    fn k138_scheduling_annotations_are_not_copied() {
        let keys = [
            "scheduling.k8s.io/workload-name",
            "scheduling.k8s.io/group-template-name",
            "scheduling.k8s.io/parent-compositepodgroup",
        ];
        let mut d = deployment(2, 1.into(), 0.into());
        d.metadata.annotations = Some(
            keys.iter()
                .chain(&["user/key"])
                .map(|k| ((*k).to_owned(), "v".to_owned()))
                .collect(),
        );
        let mut rs = ReplicaSet::default();
        assert!(copy_deployment_annotations_to_rs(&d, &mut rs));
        assert_eq!(
            rs.metadata.annotations,
            Some(BTreeMap::from([("user/key".to_owned(), "v".to_owned())]))
        );
        // Rollback: the Deployment keeps its own, the ReplicaSet's are not
        // brought back.
        set_deployment_annotations_to(&mut d, &ReplicaSet::default());
        let kept = d.metadata.annotations.unwrap_or_default();
        assert_eq!(kept.len(), keys.len());
    }

    #[test]
    fn existing_new_rs_annotations_need_update_matches_set_new_rs_annotations() {
        let mut d = deployment(2, 1.into(), 0.into());
        d.metadata.annotations = Some(BTreeMap::from([
            ("user/key".to_owned(), "v1".to_owned()),
            (REVISION_ANNOTATION.to_owned(), "99".to_owned()),
            (LAST_APPLIED_ANNOTATION.to_owned(), "{}".to_owned()),
        ]));

        let mut rs = ReplicaSet::default();
        rs.metadata.annotations = Some(BTreeMap::from([
            ("user/key".to_owned(), "v1".to_owned()),
            (REVISION_ANNOTATION.to_owned(), "5".to_owned()),
        ]));

        // Steady state: revision >= new_revision and all non-skipped annotations present.
        assert!(!existing_new_rs_annotations_need_update(&d, &rs, 5));
        let mut copy = rs.clone();
        assert!(!set_new_rs_annotations(&d, &mut copy, 5, true, 1));

        // Higher new_revision needs update.
        assert!(existing_new_rs_annotations_need_update(&d, &rs, 6));
        let mut copy = rs.clone();
        assert!(set_new_rs_annotations(&d, &mut copy, 6, true, 1));

        // Changed non-skipped deployment annotation needs update.
        let mut d2 = d.clone();
        if let Some(ann) = d2.metadata.annotations.as_mut() {
            ann.insert("user/key".to_owned(), "v2".to_owned());
        }
        assert!(existing_new_rs_annotations_need_update(&d2, &rs, 5));
        let mut copy = rs.clone();
        assert!(set_new_rs_annotations(&d2, &mut copy, 5, true, 1));

        // Unparsable revision takes slow path (`true`).
        let mut bad_rs = rs;
        if let Some(ann) = bad_rs.metadata.annotations.as_mut() {
            ann.insert(REVISION_ANNOTATION.to_owned(), "not-a-number".to_owned());
        }
        assert!(existing_new_rs_annotations_need_update(&d, &bad_rs, 5));
    }
}
