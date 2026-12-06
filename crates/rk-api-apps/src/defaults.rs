//! `apps/v1` defaulting: ports of `k8s.io/kubernetes/pkg/apis/apps/v1`
//! `SetDefaults_*` (Kubernetes v1.37.3) plus the generated
//! `SetObjectDefaults_*` walk into the pod template (`rk_api_core::defaults`).
//!
//! Every `apply_defaults_*` function is idempotent and only fills unset
//! fields; each rule mirrors a row of [`crate::apps_v1::DEFAULTS`].

#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

use rk_api_core::defaults::{
    apply_defaults_persistent_volume_claim, apply_defaults_pod_template_spec,
};
use rk_api_meta::IntOrString;

use crate::apps_v1::{
    DaemonSet, Deployment, ReplicaSet, RollingUpdateDaemonSet, RollingUpdateDeployment,
    RollingUpdateStatefulSetStrategy, StatefulSet, StatefulSetPersistentVolumeClaimRetentionPolicy,
};

/// Default `spec.replicas` of Deployments, ReplicaSets and StatefulSets.
pub const DEFAULT_REPLICAS: i32 = 1;
/// Default `spec.revisionHistoryLimit` (Deployment, DaemonSet, StatefulSet).
pub const DEFAULT_REVISION_HISTORY_LIMIT: i32 = 10;
/// Default `Deployment.spec.progressDeadlineSeconds`.
pub const DEFAULT_PROGRESS_DEADLINE_SECONDS: i32 = 600;
/// Default Deployment `maxUnavailable` / `maxSurge`.
pub const DEFAULT_DEPLOYMENT_MAX_UNAVAILABLE_AND_SURGE: &str = "25%";
/// `MaxUnavailableStatefulSet` feature gate in the v1.37 default gate set
/// (beta, on): StatefulSet rolling updates default `maxUnavailable: 1`.
pub const MAX_UNAVAILABLE_STATEFUL_SET: bool = true;

fn set_if_none<T>(slot: &mut Option<T>, value: T) {
    if slot.is_none() {
        *slot = Some(value);
    }
}

/// `SetDefaults_Deployment`: `replicas: 1`, `RollingUpdate` strategy with
/// `25%` / `25%`, `revisionHistoryLimit: 10`, `progressDeadlineSeconds:
/// 600`; then the pod-template defaults.
pub fn apply_defaults_deployment(d: &mut Deployment) {
    let spec = &mut d.spec;
    set_if_none(&mut spec.replicas, DEFAULT_REPLICAS);
    let strategy = &mut spec.strategy;
    if strategy.type_.is_empty() {
        "RollingUpdate".clone_into(&mut strategy.type_);
    }
    if strategy.type_ == "RollingUpdate" {
        let ru = strategy
            .rolling_update
            .get_or_insert_with(|| Box::new(RollingUpdateDeployment::default()));
        let pct = || IntOrString::from(DEFAULT_DEPLOYMENT_MAX_UNAVAILABLE_AND_SURGE);
        set_if_none(&mut ru.max_unavailable, pct());
        set_if_none(&mut ru.max_surge, pct());
    }
    set_if_none(
        &mut spec.revision_history_limit,
        DEFAULT_REVISION_HISTORY_LIMIT,
    );
    set_if_none(
        &mut spec.progress_deadline_seconds,
        DEFAULT_PROGRESS_DEADLINE_SECONDS,
    );
    apply_defaults_pod_template_spec(&mut spec.template);
}

/// `SetDefaults_ReplicaSet`: `replicas: 1`; then the pod-template defaults.
pub fn apply_defaults_replica_set(rs: &mut ReplicaSet) {
    set_if_none(&mut rs.spec.replicas, DEFAULT_REPLICAS);
    apply_defaults_pod_template_spec(&mut rs.spec.template);
}

/// `SetDefaults_DaemonSet`: `RollingUpdate` strategy with `maxUnavailable:
/// 1`, `maxSurge: 0`, `revisionHistoryLimit: 10`; then the pod-template
/// defaults.
pub fn apply_defaults_daemon_set(ds: &mut DaemonSet) {
    let spec = &mut ds.spec;
    let strategy = &mut spec.update_strategy;
    if strategy.type_.is_empty() {
        "RollingUpdate".clone_into(&mut strategy.type_);
    }
    if strategy.type_ == "RollingUpdate" {
        let ru = strategy
            .rolling_update
            .get_or_insert_with(|| Box::new(RollingUpdateDaemonSet::default()));
        set_if_none(&mut ru.max_unavailable, IntOrString::from(1));
        set_if_none(&mut ru.max_surge, IntOrString::from(0));
    }
    set_if_none(
        &mut spec.revision_history_limit,
        DEFAULT_REVISION_HISTORY_LIMIT,
    );
    apply_defaults_pod_template_spec(&mut spec.template);
}

/// `SetDefaults_StatefulSet`: `OrderedReady` pod management, `RollingUpdate`
/// strategy (`partition: 0`, `maxUnavailable: 1` under
/// [`MAX_UNAVAILABLE_STATEFUL_SET`]), `Retain` / `Retain` PVC retention,
/// `replicas: 1`, `revisionHistoryLimit: 10`; then the pod-template
/// defaults and, per `SetObjectDefaults_StatefulSet`, the
/// `PersistentVolumeClaim` defaults of every `volumeClaimTemplates` entry
/// (`volumeMode: Filesystem`, `status.phase: Pending`).
pub fn apply_defaults_stateful_set(ss: &mut StatefulSet) {
    let spec = &mut ss.spec;
    if spec.pod_management_policy.is_empty() {
        "OrderedReady".clone_into(&mut spec.pod_management_policy);
    }
    let strategy = &mut spec.update_strategy;
    if strategy.type_.is_empty() {
        "RollingUpdate".clone_into(&mut strategy.type_);
        strategy
            .rolling_update
            .get_or_insert_with(|| Box::new(RollingUpdateStatefulSetStrategy::default()));
    }
    if strategy.type_ == "RollingUpdate" {
        if let Some(ru) = strategy.rolling_update.as_deref_mut() {
            set_if_none(&mut ru.partition, 0);
            if MAX_UNAVAILABLE_STATEFUL_SET {
                set_if_none(&mut ru.max_unavailable, IntOrString::from(1));
            }
        }
    }
    let policy = spec
        .persistent_volume_claim_retention_policy
        .get_or_insert_with(
            || Box::new(StatefulSetPersistentVolumeClaimRetentionPolicy::default()),
        );
    for slot in [&mut policy.when_deleted, &mut policy.when_scaled] {
        if slot.is_empty() {
            "Retain".clone_into(slot);
        }
    }
    set_if_none(&mut spec.replicas, DEFAULT_REPLICAS);
    set_if_none(
        &mut spec.revision_history_limit,
        DEFAULT_REVISION_HISTORY_LIMIT,
    );
    apply_defaults_pod_template_spec(&mut spec.template);
    for t in &mut spec.volume_claim_templates {
        apply_defaults_persistent_volume_claim(t);
        // `Convert_apps_StatefulSetSpec_To_v1_StatefulSetSpec`
        // (`pkg/apis/apps/v1/conversion.go:149-165`): every served / stored
        // `apps/v1` template carries `apiVersion: v1` and `kind:
        // PersistentVolumeClaim`, whatever the request said (the inbound
        // conversion clears them, `:128-147`). Defaulting also runs on every
        // decode from storage, so this covers reads as well as writes.
        "v1".clone_into(&mut t.type_meta.api_version);
        "PersistentVolumeClaim".clone_into(&mut t.type_meta.kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_defaults() {
        let mut d = Deployment::default();
        apply_defaults_deployment(&mut d);
        assert_eq!(d.spec.replicas, Some(1));
        assert_eq!(d.spec.strategy.type_, "RollingUpdate");
        let ru = d
            .spec
            .strategy
            .rolling_update
            .as_deref()
            .cloned()
            .unwrap_or_default();
        assert_eq!(ru.max_unavailable, Some(IntOrString::from("25%")));
        assert_eq!(ru.max_surge, Some(IntOrString::from("25%")));
        assert_eq!(d.spec.revision_history_limit, Some(10));
        assert_eq!(d.spec.progress_deadline_seconds, Some(600));
        assert_eq!(d.spec.template.spec.restart_policy, "Always");
    }

    #[test]
    fn recreate_deployment_gets_no_rolling_update() {
        let mut d = Deployment::default();
        d.spec.strategy.type_ = "Recreate".into();
        apply_defaults_deployment(&mut d);
        assert!(d.spec.strategy.rolling_update.is_none());
    }

    #[test]
    fn daemon_set_and_stateful_set_defaults() {
        let mut ds = DaemonSet::default();
        apply_defaults_daemon_set(&mut ds);
        let ru = ds
            .spec
            .update_strategy
            .rolling_update
            .as_deref()
            .cloned()
            .unwrap_or_default();
        assert_eq!(ru.max_unavailable, Some(IntOrString::from(1)));
        assert_eq!(ru.max_surge, Some(IntOrString::from(0)));
        let mut ss = StatefulSet::default();
        apply_defaults_stateful_set(&mut ss);
        assert_eq!(ss.spec.pod_management_policy, "OrderedReady");
        let ru = ss
            .spec
            .update_strategy
            .rolling_update
            .as_deref()
            .cloned()
            .unwrap_or_default();
        assert_eq!(ru.partition, Some(0));
        let p = ss
            .spec
            .persistent_volume_claim_retention_policy
            .as_deref()
            .cloned()
            .unwrap_or_default();
        assert_eq!(
            (p.when_deleted.as_str(), p.when_scaled.as_str()),
            ("Retain", "Retain")
        );
    }

    #[test]
    fn stateful_set_claim_templates_get_v1_type_meta() {
        let mut ss = StatefulSet::default();
        let mut odd = rk_api_core::core_v1::PersistentVolumeClaim::default();
        "foo/v9".clone_into(&mut odd.type_meta.api_version);
        "Bar".clone_into(&mut odd.type_meta.kind);
        ss.spec.volume_claim_templates = vec![odd, Default::default()];
        apply_defaults_stateful_set(&mut ss);
        for t in &ss.spec.volume_claim_templates {
            assert_eq!(
                (t.type_meta.api_version.as_str(), t.type_meta.kind.as_str()),
                ("v1", "PersistentVolumeClaim")
            );
        }
    }
}
