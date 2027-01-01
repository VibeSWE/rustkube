//! `apps/v1` validation: ports of `k8s.io/kubernetes/pkg/apis/apps/validation`
//! (Kubernetes v1.38.0) for Deployment, ReplicaSet, DaemonSet and
//! StatefulSet, plus the
//! `apps/v1` strategy rule that `spec.selector` is immutable.
//!
//! Like `rk_api_core::validation`, every function expects a **defaulted**
//! object and returns upstream-exact paths, types and messages.

#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

use rk_api_core::core_v1::{
    PersistentVolumeClaim, PersistentVolumeClaimSpec, PersistentVolumeClaimVolumeSource,
    PodTemplateSpec, TypedLocalObjectReference, TypedObjectReference, Volume, VolumeSource,
};
use rk_api_core::validation::{
    PodValidationOptions, validate_pod_specific_annotations_with_options,
    validate_pod_template_spec_with_options,
};
use rk_api_meta::IntOrString;
use rk_api_meta::Quantity;
use rk_api_meta::generated::meta_v1::{LabelSelector, ObjectMeta};

use crate::apps_v1::{
    ControllerRevision, DaemonSet, DaemonSetUpdateStrategy, Deployment, DeploymentStrategy,
    ReplicaSet, RollingUpdateDaemonSet, RollingUpdateDeployment, RollingUpdateStatefulSetStrategy,
    StatefulSet, StatefulSetPersistentVolumeClaimRetentionPolicy, StatefulSetSpec,
};

pub use rk_api_meta::validation::*;

fn metadata_path() -> FieldPath {
    FieldPath::new("metadata")
}

// ---------------------------------------------------------------------------
// Bad-value rendering. `field.Error.ErrorBody` `json.Marshal`s every
// non-scalar bad value: versioned `metav1` types use their json tags, the
// internal `apps` types (no tags) their Go field names.
// ---------------------------------------------------------------------------

/// `json.Marshal` of an `intstr.IntOrString`: `1` or `"25%"`.
fn int_or_string_json(v: &IntOrString) -> String {
    if v.is_string() {
        json_quote(&v.str_value())
    } else {
        v.int_val().to_string()
    }
}

/// [`int_or_string_json`] as a bad value.
fn int_or_string_value(v: &IntOrString) -> BadValue {
    BadValue::GoSyntax(int_or_string_json(v))
}

/// `json.Marshal` of an internal non-pointer `intstr.IntOrString` field
/// (`None` is the zero value, `0`).
fn int_or_string_field_json(v: Option<&IntOrString>) -> String {
    v.map_or_else(|| "0".to_owned(), int_or_string_json)
}

/// `json.Marshal` of a `metav1.LabelSelector` (`omitempty` on both lists).
fn label_selector_json(s: &LabelSelector) -> String {
    let mut out = String::from("{");
    let labels = s.match_labels.as_ref().filter(|m| !m.is_empty());
    if let Some(m) = labels {
        out.push_str("\"matchLabels\":");
        out.push_str(&json_string_map(m));
    }
    if !s.match_expressions.is_empty() {
        if labels.is_some() {
            out.push(',');
        }
        out.push_str("\"matchExpressions\":[");
        for (i, r) in s.match_expressions.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"key\":");
            out.push_str(&json_quote(&r.key));
            out.push_str(",\"operator\":");
            out.push_str(&json_quote(&r.operator));
            if !r.values.is_empty() {
                out.push_str(",\"values\":");
                out.push_str(&json_string_list(&r.values));
            }
            out.push('}');
        }
        out.push(']');
    }
    out.push('}');
    out
}

/// A `*metav1.LabelSelector` bad value (`null` when unset).
fn selector_value(sel: Option<&LabelSelector>) -> BadValue {
    sel.map_or(BadValue::Null, |s| {
        BadValue::GoSyntax(label_selector_json(s))
    })
}

/// `json.Marshal` of an internal `{Type, RollingUpdate *T}` strategy, with
/// `rolling` rendering the pointee.
fn strategy_value<T>(ty: &str, ru: Option<&T>, rolling: impl FnOnce(&T) -> String) -> BadValue {
    let ru = ru.map_or_else(|| "null".to_owned(), rolling);
    BadValue::GoSyntax(format!(
        "{{\"Type\":{},\"RollingUpdate\":{ru}}}",
        json_quote(ty)
    ))
}

/// `json.Marshal` of an internal `apps.RollingUpdateStatefulSetStrategy`.
fn rolling_update_stateful_set_json(ru: &RollingUpdateStatefulSetStrategy) -> String {
    let mu = ru
        .max_unavailable
        .as_ref()
        .map_or_else(|| "null".to_owned(), int_or_string_json);
    format!(
        "{{\"Partition\":{},\"MaxUnavailable\":{mu}}}",
        ru.partition.unwrap_or(0)
    )
}

// ---------------------------------------------------------------------------
// Int-or-percent helpers.
// ---------------------------------------------------------------------------

/// `getPercentValue`: the number of a valid `"<n>%"` string. Upstream drops
/// the `strconv.Atoi` error but keeps its value, which is clamped on overflow
/// (the only way to fail here: a valid percent is all digits).
fn percent_value(v: &IntOrString) -> Option<i64> {
    if !v.is_string() {
        return None;
    }
    let s = v.str_value();
    if !is_valid_percent(&s).is_empty() {
        return None;
    }
    s.strip_suffix('%').map(|n| n.parse().unwrap_or(i64::MAX))
}

/// `getIntOrPercentValue` (`IntValue()` parses strings: `0` on a syntax
/// error, clamped on overflow).
fn int_or_percent_value(v: &IntOrString) -> i64 {
    percent_value(v).unwrap_or_else(|| v.int_value())
}

/// `ValidatePositiveIntOrPercent` (`None` is upstream's zero value, `0`).
fn validate_positive_int_or_percent(v: Option<&IntOrString>, path: &FieldPath) -> ErrorList {
    match v {
        Some(v) if v.is_string() => {
            let msgs = is_valid_percent(&v.str_value());
            msgs.into_iter()
                .map(|m| FieldError::invalid(path, int_or_string_value(v), m))
                .collect()
        }
        Some(v) => validate_nonnegative_field(i64::from(v.int_val()), path),
        None => ErrorList::new(),
    }
}

/// `IsNotMoreThan100Percent`.
fn not_more_than_100_percent(v: Option<&IntOrString>, path: &FieldPath) -> ErrorList {
    match v {
        Some(v) if percent_value(v).is_some_and(|p| p > 100) => FieldError::invalid(
            path,
            int_or_string_value(v),
            "must not be greater than 100%",
        )
        .into(),
        _ => ErrorList::new(),
    }
}

/// Validates a nonnegative count or a percentage from 0% through 100%.
/// Absolute counts have no percentage cap. Also used for policy/v1 disruption budgets.
#[must_use]
pub fn validate_bounded_int_or_percent(v: &IntOrString, path: &FieldPath) -> ErrorList {
    let mut errs = validate_positive_int_or_percent(Some(v), path);
    if errs.is_empty() {
        errs.append(not_more_than_100_percent(Some(v), path));
    }
    errs
}

fn value_of(v: Option<&IntOrString>) -> i64 {
    v.map_or(0, int_or_percent_value)
}

// ---------------------------------------------------------------------------
// Pod template / selector.
// ---------------------------------------------------------------------------

/// `!selector.Empty() && !selector.Matches(labels)` for the parsed selector:
/// `LabelSelectorAsSelector(nil)` is `labels.Nothing()`, which is not empty
/// and matches nothing, so an unset selector always mismatches; an empty
/// (`{}`) selector is `labels.Everything()` and is not checked.
fn template_labels_mismatch(
    selector: Option<&LabelSelector>,
    labels: &std::collections::BTreeMap<String, String>,
) -> bool {
    match selector {
        None => true,
        Some(s) if s.is_empty() => false,
        Some(s) => !s.matches(labels).unwrap_or(false),
    }
}

/// `ValidatePodTemplateSpecForReplicaSet` (also used by Deployments).
fn validate_template_for_replica_set(
    t: &PodTemplateSpec,
    selector: Option<&LabelSelector>,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let empty = std::collections::BTreeMap::new();
    if template_labels_mismatch(selector, t.metadata.labels.as_ref().unwrap_or(&empty)) {
        errs.push(FieldError::invalid(
            &path.child("metadata").child("labels"),
            BadValue::string_map(t.metadata.labels.as_ref()),
            "`selector` does not match template `labels`",
        ));
    }
    errs.append(validate_pod_template_spec_with_options(t, opts, path));
    let sp = path.child("spec");
    if t.spec.restart_policy != "Always" {
        errs.push(FieldError::not_supported(
            &sp.child("restartPolicy"),
            &t.spec.restart_policy,
            &["Always"],
        ));
    }
    if t.spec.active_deadline_seconds.is_some() {
        errs.push(FieldError::forbidden(
            &sp.child("activeDeadlineSeconds"),
            "activeDeadlineSeconds in ReplicaSet is not Supported",
        ));
    }
    errs
}

/// Required, strictly valid, non-empty selector (`kind` names the resource
/// in the "empty selector" message, `deployment` for ReplicaSets too, like
/// upstream).
fn validate_required_selector(
    sel: Option<&LabelSelector>,
    kind: &str,
    path: &FieldPath,
) -> ErrorList {
    let Some(s) = sel else {
        return FieldError::required(path, "").into();
    };
    let mut errs = validate_label_selector(sel, path);
    if s.is_empty() {
        errs.push(FieldError::invalid(
            path,
            selector_value(sel),
            format!("empty selector is invalid for {kind}"),
        ));
    }
    errs
}

/// Template validation gated on the selector parsing (`LabelSelectorAsSelector`).
fn validate_selector_and_template(
    sel: Option<&LabelSelector>,
    t: &PodTemplateSpec,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    if sel.is_some_and(|s| s.validate().is_err()) {
        return FieldError::invalid(
            &path.child("selector"),
            selector_value(sel),
            "invalid label selector",
        )
        .into();
    }
    validate_template_for_replica_set(t, sel, opts, &path.child("template"))
}

/// `apps/v1` strategies: `spec.selector` is immutable
/// (`pkg/apis/apps/validation/validation.go:398` +
/// `apimachinery/pkg/api/validation/objectmeta.go:139` use
/// `apiequality.Semantic.DeepEqual`, so `matchLabels: {}` equals omitted).
fn validate_selector_immutable(
    new: Option<&LabelSelector>,
    old: Option<&LabelSelector>,
) -> ErrorList {
    let eq = match (new, old) {
        (None, None) => true,
        (Some(n), Some(o)) => rk_api_meta::semantic_eq(n, o),
        _ => false,
    };
    if eq {
        ErrorList::new()
    } else {
        FieldError::immutable(
            &FieldPath::new("spec").child("selector"),
            selector_value(new),
        )
        .into()
    }
}

/// `validateDelegationAnnotationsUpdate` of Deployments and ReplicaSets, on
/// the main resource and `/status`.
#[must_use]
pub fn delegation_immutable(new: &ObjectMeta, old: &ObjectMeta) -> ErrorList {
    validate_delegation_annotations_update(
        new,
        old,
        &DELEGATION_ANNOTATIONS,
        &metadata_path().child("annotations"),
    )
}

// ---------------------------------------------------------------------------
// Deployment.
// ---------------------------------------------------------------------------

/// `json.Marshal` of an internal `apps.DeploymentStrategy`.
fn deployment_strategy_value(s: &DeploymentStrategy) -> BadValue {
    strategy_value(&s.type_, s.rolling_update.as_deref(), |ru| {
        format!(
            "{{\"MaxUnavailable\":{},\"MaxSurge\":{}}}",
            int_or_string_field_json(ru.max_unavailable.as_ref()),
            int_or_string_field_json(ru.max_surge.as_ref())
        )
    })
}

/// `ValidateRollingUpdateDeployment`.
fn validate_rolling_update_deployment(ru: &RollingUpdateDeployment, path: &FieldPath) -> ErrorList {
    let (mu, ms) = (ru.max_unavailable.as_ref(), ru.max_surge.as_ref());
    let mu_path = path.child("maxUnavailable");
    let mut errs = validate_positive_int_or_percent(mu, &mu_path);
    errs.append(validate_positive_int_or_percent(
        ms,
        &path.child("maxSurge"),
    ));
    if value_of(mu) == 0 && value_of(ms) == 0 {
        let bad = mu.map_or(BadValue::Omitted, int_or_string_value);
        errs.push(FieldError::invalid(
            &mu_path,
            bad,
            "may not be 0 when `maxSurge` is 0",
        ));
    }
    errs.append(not_more_than_100_percent(mu, &mu_path));
    errs
}

/// `ValidateDeploymentStrategy`.
fn validate_deployment_strategy(s: &DeploymentStrategy, path: &FieldPath) -> ErrorList {
    let rp = path.child("rollingUpdate");
    match (s.type_.as_str(), s.rolling_update.as_deref()) {
        ("Recreate", Some(_)) => FieldError::forbidden(
            &rp,
            "may not be specified when strategy `type` is 'Recreate'",
        )
        .into(),
        ("Recreate", None) => ErrorList::new(),
        ("RollingUpdate", None) => {
            FieldError::required(&rp, "this should be defaulted and never be nil").into()
        }
        ("RollingUpdate", Some(ru)) => validate_rolling_update_deployment(ru, &rp),
        _ => FieldError::not_supported(
            path,
            deployment_strategy_value(s),
            &["Recreate", "RollingUpdate"],
        )
        .into(),
    }
}

/// `ValidateDeployment`: DNS-subdomain name; non-negative replicas; required,
/// non-empty selector matching the template labels; template valid with
/// `restartPolicy: Always` and no `activeDeadlineSeconds`; strategy rules;
/// non-negative `minReadySeconds` / `revisionHistoryLimit`; and
/// `progressDeadlineSeconds > minReadySeconds`.
#[must_use]
pub fn validate_deployment(d: &Deployment) -> ErrorList {
    let mut errs = validate_object_meta(&d.metadata, true, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_deployment_spec(d, PodValidationOptions::TEMPLATE));
    errs.append(validate_delegation_annotations(
        &d.metadata,
        None,
        &metadata_path().child("annotations"),
    ));
    errs
}

fn validate_deployment_spec(d: &Deployment, opts: PodValidationOptions) -> ErrorList {
    let sp = FieldPath::new("spec");
    let spec = &d.spec;
    let sel = spec.selector.as_deref();
    let mut errs =
        validate_nonnegative_field(i64::from(spec.replicas.unwrap_or(0)), &sp.child("replicas"));
    errs.append(validate_required_selector(
        sel,
        "deployment",
        &sp.child("selector"),
    ));
    errs.append(validate_selector_and_template(
        sel,
        &spec.template,
        opts,
        &sp,
    ));
    errs.append(validate_deployment_strategy(
        &spec.strategy,
        &sp.child("strategy"),
    ));
    errs.append(validate_nonnegative_field(
        i64::from(spec.min_ready_seconds),
        &sp.child("minReadySeconds"),
    ));
    if let Some(r) = spec.revision_history_limit {
        errs.append(validate_nonnegative_field(
            i64::from(r),
            &sp.child("revisionHistoryLimit"),
        ));
    }
    if let Some(p) = spec.progress_deadline_seconds {
        let pp = sp.child("progressDeadlineSeconds");
        errs.append(validate_nonnegative_field(i64::from(p), &pp));
        if p <= spec.min_ready_seconds {
            errs.push(FieldError::invalid(
                &pp,
                p,
                "must be greater than minReadySeconds",
            ));
        }
    }
    errs
}

/// `ValidateDeploymentUpdate` plus the `apps/v1` selector-immutability rule.
#[must_use]
pub fn validate_deployment_update(new: &Deployment, old: &Deployment) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    let opts = PodValidationOptions::for_pod_template_update(&old.spec.template);
    errs.append(validate_deployment_spec(new, opts));
    errs.append(delegation_immutable(&new.metadata, &old.metadata));
    errs.append(validate_selector_immutable(
        new.spec.selector.as_deref(),
        old.spec.selector.as_deref(),
    ));
    errs
}

// ---------------------------------------------------------------------------
// ReplicaSet.
// ---------------------------------------------------------------------------

/// `ValidateReplicaSet`: DNS-subdomain name; non-negative replicas and
/// `minReadySeconds`; required, non-empty selector matching the template;
/// template valid with `restartPolicy: Always`.
#[must_use]
pub fn validate_replica_set(rs: &ReplicaSet) -> ErrorList {
    let mut errs =
        validate_object_meta(&rs.metadata, true, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_replica_set_spec(
        rs,
        PodValidationOptions::TEMPLATE,
    ));
    errs.append(validate_delegation_annotations(
        &rs.metadata,
        None,
        &metadata_path().child("annotations"),
    ));
    errs
}

fn validate_replica_set_spec(rs: &ReplicaSet, opts: PodValidationOptions) -> ErrorList {
    let sp = FieldPath::new("spec");
    let spec = &rs.spec;
    let sel = spec.selector.as_deref();
    let mut errs =
        validate_nonnegative_field(i64::from(spec.replicas.unwrap_or(0)), &sp.child("replicas"));
    errs.append(validate_nonnegative_field(
        i64::from(spec.min_ready_seconds),
        &sp.child("minReadySeconds"),
    ));
    errs.append(validate_required_selector(
        sel,
        "deployment",
        &sp.child("selector"),
    ));
    errs.append(validate_selector_and_template(
        sel,
        &spec.template,
        opts,
        &sp,
    ));
    errs
}

/// `ValidateReplicaSetUpdate` plus the `apps/v1` selector-immutability rule.
#[must_use]
pub fn validate_replica_set_update(new: &ReplicaSet, old: &ReplicaSet) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(delegation_immutable(&new.metadata, &old.metadata));
    let opts = PodValidationOptions::for_pod_template_update(&old.spec.template);
    errs.append(validate_replica_set_spec(new, opts));
    errs.append(validate_selector_immutable(
        new.spec.selector.as_deref(),
        old.spec.selector.as_deref(),
    ));
    errs
}

// ---------------------------------------------------------------------------
// DaemonSet.
// ---------------------------------------------------------------------------

/// `json.Marshal` of an internal `apps.DaemonSetUpdateStrategy`.
fn daemon_set_strategy_value(s: &DaemonSetUpdateStrategy) -> BadValue {
    strategy_value(&s.type_, s.rolling_update.as_deref(), |ru| {
        format!(
            "{{\"MaxUnavailable\":{},\"MaxSurge\":{}}}",
            int_or_string_field_json(ru.max_unavailable.as_ref()),
            int_or_string_field_json(ru.max_surge.as_ref())
        )
    })
}

/// `ValidateRollingUpdateDaemonSet`: exactly one of `maxUnavailable` /
/// `maxSurge` is non-zero, both at most 100%.
fn validate_rolling_update_daemon_set(ru: &RollingUpdateDaemonSet, path: &FieldPath) -> ErrorList {
    let (mu, ms) = (ru.max_unavailable.as_ref(), ru.max_surge.as_ref());
    let (mu_path, ms_path) = (path.child("maxUnavailable"), path.child("maxSurge"));
    let mut errs = validate_positive_int_or_percent(mu, &mu_path);
    errs.append(validate_positive_int_or_percent(ms, &ms_path));
    errs.append(not_more_than_100_percent(mu, &mu_path));
    errs.append(not_more_than_100_percent(ms, &ms_path));
    match (value_of(mu) != 0, value_of(ms) != 0) {
        (true, true) => errs.push(FieldError::invalid(
            &ms_path,
            ms.map_or(BadValue::Omitted, int_or_string_value),
            "may not be set when maxUnavailable is non-zero",
        )),
        (false, false) => errs.push(FieldError::required(
            &mu_path,
            "cannot be 0 when maxSurge is 0",
        )),
        _ => {}
    }
    errs
}

/// `ValidateDaemonSetUpdateStrategy`.
fn validate_daemon_set_update_strategy(s: &DaemonSetUpdateStrategy, path: &FieldPath) -> ErrorList {
    match (s.type_.as_str(), s.rolling_update.as_deref()) {
        ("OnDelete", _) => ErrorList::new(),
        ("RollingUpdate", None) => FieldError::required(&path.child("rollingUpdate"), "").into(),
        ("RollingUpdate", Some(ru)) => {
            validate_rolling_update_daemon_set(ru, &path.child("rollingUpdate"))
        }
        _ => FieldError::not_supported(
            path,
            daemon_set_strategy_value(s),
            &["RollingUpdate", "OnDelete"],
        )
        .into(),
    }
}

/// DaemonSet template rules (`ValidateDaemonSetSpec`'s template part).
fn validate_daemon_set_template(
    t: &PodTemplateSpec,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = validate_pod_template_spec_with_options(t, opts, path);
    let sp = path.child("spec");
    if t.spec.restart_policy != "Always" {
        errs.push(FieldError::not_supported(
            &sp.child("restartPolicy"),
            &t.spec.restart_policy,
            &["Always"],
        ));
    }
    if let Some(a) = t.spec.active_deadline_seconds {
        errs.push(FieldError::invalid(
            &sp.child("activeDeadlineSeconds"),
            a,
            "activeDeadlineSeconds in DaemonSet is not Supported",
        ));
    }
    errs
}

fn validate_daemon_set_spec(ds: &DaemonSet, opts: PodValidationOptions) -> ErrorList {
    let sp = FieldPath::new("spec");
    let spec = &ds.spec;
    let sel = spec.selector.as_deref();
    let sel_path = sp.child("selector");
    let mut errs = validate_label_selector(sel, &sel_path);
    let empty = std::collections::BTreeMap::new();
    let labels = spec.template.metadata.labels.as_ref().unwrap_or(&empty);
    let parsed = sel.map_or(Ok(false), |s| s.matches(labels));
    if matches!(parsed, Ok(false)) {
        errs.push(FieldError::invalid(
            &sp.child("template").child("metadata").child("labels"),
            BadValue::string_map(spec.template.metadata.labels.as_ref()),
            "`selector` does not match template `labels`",
        ));
    }
    if sel.is_some_and(LabelSelector::is_empty) {
        errs.push(FieldError::invalid(
            &sel_path,
            selector_value(sel),
            "empty selector is invalid for daemonset",
        ));
    }
    errs.append(validate_daemon_set_template(
        &spec.template,
        opts,
        &sp.child("template"),
    ));
    errs.append(validate_nonnegative_field(
        i64::from(spec.min_ready_seconds),
        &sp.child("minReadySeconds"),
    ));
    errs.append(validate_nonnegative_field(
        crate::strategy::template_generation(ds).unwrap_or(0),
        &sp.child("templateGeneration"),
    ));
    errs.append(validate_daemon_set_update_strategy(
        &spec.update_strategy,
        &sp.child("updateStrategy"),
    ));
    if let Some(r) = spec.revision_history_limit {
        errs.append(validate_nonnegative_field(
            i64::from(r),
            &sp.child("revisionHistoryLimit"),
        ));
    }
    errs
}

/// `ValidateDaemonSet`: DNS-subdomain name; selector valid, non-empty and
/// matching the template labels; template valid with `restartPolicy: Always`
/// and no `activeDeadlineSeconds`; update-strategy rules.
///
/// Validates metadata without `deprecated.daemonset.template.generation` so
/// annotation-size checks match upstream's internal `*apps.DaemonSet`
/// (`pkg/apis/apps/v1/conversion.go:110-112`,
/// `apimachinery/pkg/api/validation/objectmeta.go:61`).
#[must_use]
pub fn validate_daemon_set(ds: &DaemonSet) -> ErrorList {
    let meta = crate::strategy::meta_without_template_generation(&ds.metadata);
    let mut errs = validate_object_meta(&meta, true, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_daemon_set_spec(ds, PodValidationOptions::TEMPLATE));
    errs
}

/// `ValidateDaemonSetUpdate` (`pkg/apis/apps/validation/validation.go:373-401`)
/// plus the `apps/v1` selector-immutability rule.
#[must_use]
pub fn validate_daemon_set_update(new: &DaemonSet, old: &DaemonSet) -> ErrorList {
    let new_meta = crate::strategy::meta_without_template_generation(&new.metadata);
    let old_meta = crate::strategy::meta_without_template_generation(&old.metadata);
    let mut errs = validate_object_meta_update(&new_meta, &old_meta, &metadata_path());
    // `ValidateDaemonSetSpecUpdate` (`validation.go:385-387`): a wrapped
    // `int64` overflow (`i64::MAX + 1 -> i64::MIN`) or explicit decrement
    // fails validation on `spec.templateGeneration`.
    let new_tg = crate::strategy::template_generation(new).unwrap_or(0);
    let old_tg = crate::strategy::template_generation(old).unwrap_or(0);
    if new_tg < old_tg {
        errs.push(FieldError::invalid(
            &FieldPath::new("spec").child("templateGeneration"),
            new_tg,
            "must not be decremented",
        ));
    }
    errs.append(validate_selector_immutable(
        new.spec.selector.as_deref(),
        old.spec.selector.as_deref(),
    ));
    let opts = PodValidationOptions::for_pod_template_update(&old.spec.template);
    errs.append(validate_daemon_set_spec(new, opts));
    errs
}

// ---------------------------------------------------------------------------
// ControllerRevision.
// ---------------------------------------------------------------------------

/// `validateControllerRevision` (`pkg/apis/apps/validation/validation.go:328`):
/// DNS-subdomain name and a non-negative `revision`.
fn validate_controller_revision_common(cr: &ControllerRevision) -> ErrorList {
    let mut errs =
        validate_object_meta(&cr.metadata, true, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_nonnegative_field(
        cr.revision,
        &FieldPath::new("revision"),
    ));
    errs
}

/// `ValidateControllerRevisionCreate` (`validation.go:335-351`): `data` must
/// be present, fully parseable by Go `json.Unmarshal(raw, &v)` (rejecting
/// invalid syntax, excessive nesting and out-of-`float64`-range numbers such
/// as `1e400`, including on protobuf-carried raw bytes), and decode to a JSON
/// object (`null` and missing `data` are "mandatory", any other valid JSON
/// value "must be a valid JSON object").
#[must_use]
pub fn validate_controller_revision(cr: &ControllerRevision) -> ErrorList {
    let mut errs = validate_controller_revision_common(cr);
    let path = FieldPath::new("data");
    match cr.data.raw() {
        None => errs.push(FieldError::required(&path, "data is mandatory")),
        Some(raw) => match rk_api_meta::validate_json_any(raw) {
            Ok(rk_api_meta::JsonTopKind::Object) => {}
            Ok(rk_api_meta::JsonTopKind::Null) => {
                errs.push(FieldError::required(&path, "data is mandatory"));
            }
            Ok(rk_api_meta::JsonTopKind::Other) => errs.push(FieldError::required(
                &path,
                "data must be a valid JSON object",
            )),
            Err(e) => errs.push(FieldError::invalid(
                &path,
                "<value omitted>",
                format!("error parsing data: {e}"),
            )),
        },
    }
    errs
}

/// `ValidateControllerRevisionUpdate` (`validation.go:356-363`): `data` is
/// immutable (byte-for-byte, as `Semantic.DeepEqual` compares
/// `RawExtension.Raw`).
#[must_use]
pub fn validate_controller_revision_update(
    new: &ControllerRevision,
    old: &ControllerRevision,
) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(validate_controller_revision_common(new));
    errs.append(validate_immutable_field(
        &new.data,
        &old.data,
        &FieldPath::new("data"),
        || {
            // `json.Marshal(RawExtension)` is the raw payload (`null` when nil).
            let mut out = Vec::new();
            match new.data.write_json(&mut out) {
                Ok(()) => BadValue::GoSyntax(String::from_utf8_lossy(&out).into_owned()),
                Err(_) => BadValue::Omitted,
            }
        },
    ));
    errs
}

// ---------------------------------------------------------------------------
// StatefulSet.
// ---------------------------------------------------------------------------

/// `StatefulSetRecreateStrategy` feature gate in the v1.38 default gate set
/// (beta, on): `updateStrategy.type: Recreate` is accepted.
pub const STATEFUL_SET_RECREATE_STRATEGY: bool = true;

/// `StatefulSetValidationOptions` (the registry strategy's choices).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatefulSetValidationOptions {
    /// Skip the DNS-label check of `spec.serviceName` (update: immutable).
    pub allow_invalid_service_name: bool,
    /// Skip `ValidatePodTemplateSpec` (update of an already-invalid object).
    pub skip_validate_pod_template_spec: bool,
    /// Skip `volumeClaimTemplates` validation (update: immutable).
    pub skip_validate_volume_claim_templates: bool,
    /// Accept `updateStrategy.type: Recreate`.
    pub allow_recreate_strategy: bool,
}

impl StatefulSetValidationOptions {
    /// `statefulSetStrategy.Validate` (create).
    pub const CREATE: Self = Self {
        allow_invalid_service_name: false,
        skip_validate_pod_template_spec: false,
        skip_validate_volume_claim_templates: false,
        allow_recreate_strategy: STATEFUL_SET_RECREATE_STRATEGY,
    };
}

/// `ValidatePersistentVolumeClaimRetentionPolicyType`.
fn validate_pvc_retention_policy_type(policy: &str, path: &FieldPath) -> ErrorList {
    match policy {
        "Retain" | "Delete" => ErrorList::new(),
        _ => FieldError::not_supported(path, policy, &["Retain", "Delete"]).into(),
    }
}

/// `ValidatePersistentVolumeClaimRetentionPolicy`.
fn validate_pvc_retention_policy(
    p: Option<&StatefulSetPersistentVolumeClaimRetentionPolicy>,
    path: &FieldPath,
) -> ErrorList {
    let Some(p) = p else {
        return ErrorList::new();
    };
    let mut errs = validate_pvc_retention_policy_type(&p.when_deleted, &path.child("whenDeleted"));
    errs.append(validate_pvc_retention_policy_type(
        &p.when_scaled,
        &path.child("whenScaled"),
    ));
    errs
}

/// `supportedAccessModes`, sorted as `sets.List` returns them.
const SUPPORTED_ACCESS_MODES: [&str; 4] = [
    "ReadOnlyMany",
    "ReadWriteMany",
    "ReadWriteOnce",
    "ReadWriteOncePod",
];

/// The shared part of `validateDataSource` / `validateDataSourceRef`:
/// `name` and `kind` are required, the core group (`apiGroup` unset or
/// empty) only holds `PersistentVolumeClaim`, and a non-empty `apiGroup`
/// is a DNS-1123 subdomain (`AllowInvalidAPIGroupInDataSourceOrRef` is
/// off on create).
fn validate_typed_reference(
    name: &str,
    kind: &str,
    api_group: Option<&str>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if name.is_empty() {
        errs.push(FieldError::required(&path.child("name"), ""));
    }
    if kind.is_empty() {
        errs.push(FieldError::required(&path.child("kind"), ""));
    }
    let group = api_group.unwrap_or_default();
    if group.is_empty() && kind != "PersistentVolumeClaim" {
        errs.push(FieldError::invalid(
            path,
            kind,
            "must be 'PersistentVolumeClaim' when referencing the default apiGroup",
        ));
    }
    if !group.is_empty() {
        errs.append(invalid_each(
            &path.child("apiGroup"),
            group,
            is_dns1123_subdomain(group),
        ));
    }
    errs
}

/// `validateDataSource`.
fn validate_data_source(ds: &TypedLocalObjectReference, path: &FieldPath) -> ErrorList {
    validate_typed_reference(&ds.name, &ds.kind, ds.api_group.as_deref(), path)
}

/// `validateDataSourceRef`: [`validate_data_source`]'s rules plus a
/// non-empty `namespace` must be a valid namespace name.
fn validate_data_source_ref(r: &TypedObjectReference, path: &FieldPath) -> ErrorList {
    let mut errs = validate_typed_reference(&r.name, &r.kind, r.api_group.as_deref(), path);
    if let Some(ns) = r.namespace.as_deref().filter(|n| !n.is_empty()) {
        errs.append(invalid_each(
            &path.child("namespace"),
            ns,
            name_is_dns_label(ns, false),
        ));
    }
    errs
}

/// `isDataSourceEqualDataSourceRef`.
fn data_source_equals_ref(ds: &TypedLocalObjectReference, r: &TypedObjectReference) -> bool {
    ds.api_group == r.api_group && ds.kind == r.kind && ds.name == r.name
}

/// The `dataSource` / `dataSourceRef` rules of
/// `ValidatePersistentVolumeClaimSpec`: each is validated when set, and
/// when both are set they must agree (or, with a cross-namespace
/// `dataSourceRef`, `dataSource` must be unset). Upstream passes the
/// `*field.Path` itself as the bad value, which `json.Marshal`s to `{}`.
fn validate_pvc_data_sources(spec: &PersistentVolumeClaimSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let ds = spec.data_source.as_deref();
    let dsr = spec.data_source_ref.as_deref();
    if let Some(ds) = ds {
        errs.append(validate_data_source(ds, &path.child("dataSource")));
    }
    if let Some(r) = dsr {
        errs.append(validate_data_source_ref(r, &path.child("dataSourceRef")));
    }
    let cross_ns = dsr.is_some_and(|r| r.namespace.as_deref().is_some_and(|n| !n.is_empty()));
    let msg = match (ds, dsr) {
        (Some(_), Some(_)) if cross_ns => {
            Some("may not be specified when dataSourceRef.namespace is specified")
        }
        (Some(ds), Some(r)) if !data_source_equals_ref(ds, r) => Some("must match dataSourceRef"),
        _ => None,
    };
    if let Some(msg) = msg {
        errs.push(FieldError::invalid(
            path,
            BadValue::GoSyntax("{}".to_owned()),
            msg,
        ));
    }
    errs
}

/// The create-time `ValidatePersistentVolumeClaimSpec` rules on access
/// modes, selector, the `storage` request, class names, `volumeMode` and
/// `dataSource` / `dataSourceRef`.
fn validate_pvc_template_spec(spec: &PersistentVolumeClaimSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let am = path.child("accessModes");
    if spec.access_modes.is_empty() {
        errs.push(FieldError::required(
            &am,
            "at least 1 access mode is required",
        ));
    }
    if spec.selector.is_some() {
        errs.append(validate_label_selector(
            spec.selector.as_deref(),
            &path.child("selector"),
        ));
    }
    let (mut rwop, mut other) = (false, false);
    for mode in &spec.access_modes {
        if !SUPPORTED_ACCESS_MODES.contains(&mode.as_str()) {
            errs.push(FieldError::not_supported(
                &am,
                mode,
                &SUPPORTED_ACCESS_MODES,
            ));
        } else if mode == "ReadWriteOncePod" {
            rwop = true;
        } else {
            other = true;
        }
    }
    if rwop && other {
        errs.push(FieldError::forbidden(
            &am,
            "may not use ReadWriteOncePod with other access modes",
        ));
    }
    // Upstream's path quirk: `resources[storage]`, not `resources.requests`.
    let sp = path.child("resources").key("storage");
    match spec
        .resources
        .requests
        .as_ref()
        .and_then(|r| r.get("storage"))
    {
        None => errs.push(FieldError::required(&sp, "")),
        Some(q) if *q <= Quantity::default() => {
            errs.push(FieldError::invalid(
                &sp,
                q.as_str(),
                "must be greater than zero",
            ));
        }
        Some(_) => {}
    }
    for (name, field) in [
        (spec.storage_class_name.as_deref(), "storageClassName"),
        (
            spec.volume_attributes_class_name.as_deref(),
            "volumeAttributesClassName",
        ),
    ] {
        if let Some(n) = name.filter(|n| !n.is_empty()) {
            for msg in is_dns1123_subdomain(n) {
                errs.push(FieldError::invalid(&path.child(field), n, msg));
            }
        }
    }
    if let Some(m) = spec.volume_mode.as_deref() {
        if !matches!(m, "Block" | "Filesystem") {
            errs.push(FieldError::not_supported(
                &path.child("volumeMode"),
                m,
                &["Block", "Filesystem"],
            ));
        }
    }
    errs.append(validate_pvc_data_sources(spec, path));
    errs
}

/// `validateRollingUpdateStatefulSet`.
fn validate_rolling_update_stateful_set(
    ru: &RollingUpdateStatefulSetStrategy,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = validate_nonnegative_field(
        i64::from(ru.partition.unwrap_or(0)),
        &path.child("partition"),
    );
    if let Some(mu) = ru.max_unavailable.as_ref() {
        let mp = path.child("maxUnavailable");
        errs.append(validate_positive_int_or_percent(Some(mu), &mp));
        if int_or_percent_value(mu) == 0 {
            errs.push(FieldError::invalid(
                &mp,
                int_or_string_value(mu),
                "cannot be 0",
            ));
        }
        errs.append(not_more_than_100_percent(Some(mu), &mp));
    }
    errs
}

/// The `updateStrategy` switch of `ValidateStatefulSetSpec`.
fn validate_stateful_set_update_strategy(
    spec: &StatefulSetSpec,
    path: &FieldPath,
    set_opts: StatefulSetValidationOptions,
) -> ErrorList {
    let s = &spec.update_strategy;
    let rp = path.child("rollingUpdate");
    let only_rolling = |ru: &RollingUpdateStatefulSetStrategy| -> ErrorList {
        FieldError::invalid(
            &rp,
            BadValue::GoSyntax(rolling_update_stateful_set_json(ru)),
            "only allowed for updateStrategy 'RollingUpdate'",
        )
        .into()
    };
    match (s.type_.as_str(), s.rolling_update.as_deref()) {
        ("", _) => FieldError::required(path, "").into(),
        ("OnDelete", Some(ru)) => only_rolling(ru),
        ("Recreate", Some(ru)) if set_opts.allow_recreate_strategy => only_rolling(ru),
        ("RollingUpdate", Some(ru)) => validate_rolling_update_stateful_set(ru, &rp),
        ("OnDelete" | "RollingUpdate", None) => ErrorList::new(),
        ("Recreate", None) if set_opts.allow_recreate_strategy => ErrorList::new(),
        _ => {
            let msg = if set_opts.allow_recreate_strategy {
                "must be 'RollingUpdate', 'OnDelete', or 'Recreate'"
            } else {
                "must be 'RollingUpdate' or 'OnDelete'"
            };
            FieldError::invalid(
                path,
                strategy_value(&s.type_, s.rolling_update.as_deref(), |ru| {
                    rolling_update_stateful_set_json(ru)
                }),
                msg,
            )
            .into()
        }
    }
}

/// The template `ValidateStatefulSetSpec` validates: `subdomain` /
/// `hostname` cleared (the controller overwrites them) and one
/// `persistentVolumeClaim` volume per claim template (sorted by name)
/// replacing same-named template volumes.
fn stateful_set_template_to_validate(
    spec: &StatefulSetSpec,
) -> std::borrow::Cow<'_, PodTemplateSpec> {
    let t = &spec.template;
    if t.spec.subdomain.is_empty()
        && t.spec.hostname.is_empty()
        && spec.volume_claim_templates.is_empty()
    {
        return std::borrow::Cow::Borrowed(t);
    }
    let mut t = t.clone();
    t.spec.subdomain.clear();
    t.spec.hostname.clear();
    if !spec.volume_claim_templates.is_empty() {
        let claims: std::collections::BTreeMap<&str, &PersistentVolumeClaim> = spec
            .volume_claim_templates
            .iter()
            .map(|c| (c.metadata.name.as_str(), c))
            .collect();
        let mut volumes: Vec<Volume> = claims
            .keys()
            .map(|name| Volume {
                name: (*name).to_owned(),
                volume_source: VolumeSource {
                    persistent_volume_claim: Some(Box::new(PersistentVolumeClaimVolumeSource {
                        claim_name: (*name).to_owned(),
                        ..PersistentVolumeClaimVolumeSource::default()
                    })),
                    ..VolumeSource::default()
                },
            })
            .collect();
        volumes.extend(
            t.spec
                .volumes
                .drain(..)
                .filter(|v| !claims.contains_key(v.name.as_str())),
        );
        t.spec.volumes = volumes;
    }
    std::borrow::Cow::Owned(t)
}

/// `ValidatePodTemplateSpecForStatefulSet`. Like upstream, the template
/// labels / annotations are checked a second time at `template.labels` /
/// `template.annotations` after `ValidatePodTemplateSpec`.
fn validate_pod_template_spec_for_stateful_set(
    t: &PodTemplateSpec,
    selector: Option<&LabelSelector>,
    path: &FieldPath,
    pod_opts: PodValidationOptions,
    set_opts: StatefulSetValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let empty = std::collections::BTreeMap::new();
    if template_labels_mismatch(selector, t.metadata.labels.as_ref().unwrap_or(&empty)) {
        errs.push(FieldError::invalid(
            &path.child("metadata").child("labels"),
            BadValue::string_map(t.metadata.labels.as_ref()),
            "`selector` does not match template `labels`",
        ));
    }
    if !set_opts.skip_validate_pod_template_spec {
        errs.append(validate_pod_template_spec_with_options(t, pod_opts, path));
    }
    let ap = path.child("annotations");
    errs.append(validate_labels(
        t.metadata.labels.as_ref(),
        &path.child("labels"),
    ));
    errs.append(validate_annotations(t.metadata.annotations.as_ref(), &ap));
    errs.append(validate_pod_specific_annotations_with_options(
        t.metadata.annotations.as_ref(),
        &t.spec,
        &ap,
        pod_opts,
    ));
    errs
}

/// `ValidateStatefulSetSpec`.
fn validate_stateful_set_spec(
    spec: &StatefulSetSpec,
    sp: &FieldPath,
    pod_opts: PodValidationOptions,
    set_opts: StatefulSetValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let pmp = sp.child("podManagementPolicy");
    match spec.pod_management_policy.as_str() {
        "" => errs.push(FieldError::required(&pmp, "")),
        "OrderedReady" | "Parallel" => {}
        other => errs.push(FieldError::invalid(
            &pmp,
            other,
            "must be 'OrderedReady' or 'Parallel'",
        )),
    }
    errs.append(validate_stateful_set_update_strategy(
        spec,
        &sp.child("updateStrategy"),
        set_opts,
    ));
    errs.append(validate_pvc_retention_policy(
        spec.persistent_volume_claim_retention_policy.as_deref(),
        &sp.child("persistentVolumeClaimRetentionPolicy"),
    ));
    if !set_opts.skip_validate_volume_claim_templates {
        let vp = sp.child("volumeClaimTemplates");
        for (i, pvc) in spec.volume_claim_templates.iter().enumerate() {
            errs.append(validate_pvc_template_spec(
                &pvc.spec,
                &vp.index(i).child("spec"),
            ));
        }
    }
    errs.append(validate_nonnegative_field(
        i64::from(spec.replicas.unwrap_or(0)),
        &sp.child("replicas"),
    ));
    errs.append(validate_nonnegative_field(
        i64::from(spec.min_ready_seconds),
        &sp.child("minReadySeconds"),
    ));
    if let Some(o) = spec.ordinals.as_deref() {
        errs.append(validate_nonnegative_field(
            i64::from(o.start),
            &sp.child("ordinals.start"),
        ));
    }
    if !set_opts.allow_invalid_service_name && !spec.service_name.is_empty() {
        errs.append(validate_dns1123_label(
            &spec.service_name,
            &sp.child("serviceName"),
        ));
    }
    let sel = spec.selector.as_deref();
    let sel_path = sp.child("selector");
    match sel {
        None => errs.push(FieldError::required(&sel_path, "")),
        Some(s) => {
            errs.append(validate_label_selector(sel, &sel_path));
            if s.is_empty() {
                errs.push(FieldError::invalid(
                    &sel_path,
                    selector_value(sel),
                    "empty selector is invalid for statefulset",
                ));
            }
        }
    }
    if sel.is_some_and(|s| s.validate().is_err()) {
        errs.push(FieldError::invalid(&sel_path, selector_value(sel), ""));
    } else {
        errs.append(validate_pod_template_spec_for_stateful_set(
            &stateful_set_template_to_validate(spec),
            sel,
            &sp.child("template"),
            pod_opts,
            set_opts,
        ));
    }
    let tsp = sp.child("template").child("spec");
    if spec.template.spec.restart_policy != "Always" {
        errs.push(FieldError::not_supported(
            &tsp.child("restartPolicy"),
            &spec.template.spec.restart_policy,
            &["Always"],
        ));
    }
    if spec.template.spec.active_deadline_seconds.is_some() {
        errs.push(FieldError::forbidden(
            &tsp.child("activeDeadlineSeconds"),
            "activeDeadlineSeconds in StatefulSet is not Supported",
        ));
    }
    errs
}

/// `ValidateStatefulSet` with [`StatefulSetValidationOptions::CREATE`]:
/// DNS-label name; `podManagementPolicy` `OrderedReady` / `Parallel`;
/// `updateStrategy` `RollingUpdate` (`partition >= 0`, `maxUnavailable` in
/// `1..=100%`) / `OnDelete`; PVC retention `Retain` / `Delete`; claim
/// templates; non-negative `replicas`, `minReadySeconds`, `ordinals.start`;
/// DNS-label `serviceName`; required, non-empty selector matching the
/// template labels; template valid (claim-template volumes added,
/// `hostname` / `subdomain` ignored) with `restartPolicy: Always` and no
/// `activeDeadlineSeconds`.
///
/// Known gap: the claim templates' `dataSource` / `dataSourceRef` are not
/// validated.
#[must_use]
pub fn validate_stateful_set(ss: &StatefulSet) -> ErrorList {
    let mut errs = validate_object_meta(&ss.metadata, true, name_is_dns_label, &metadata_path());
    errs.append(validate_stateful_set_spec(
        &ss.spec,
        &FieldPath::new("spec"),
        PodValidationOptions::TEMPLATE,
        StatefulSetValidationOptions::CREATE,
    ));
    errs
}

/// `ValidateStatefulSetUpdate` with the registry's update options: the name
/// is not re-validated, `serviceName` and claim templates are not
/// re-validated, the template is skipped when the old spec was already
/// invalid, and `selector`, `volumeClaimTemplates`, `serviceName` and
/// `podManagementPolicy` are immutable.
#[must_use]
pub fn validate_stateful_set_update(new: &StatefulSet, old: &StatefulSet) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    let pod_opts = PodValidationOptions::for_pod_template_update(&old.spec.template);
    let mut set_opts = StatefulSetValidationOptions {
        allow_invalid_service_name: true,
        skip_validate_volume_claim_templates: true,
        allow_recreate_strategy: STATEFUL_SET_RECREATE_STRATEGY
            || old.spec.update_strategy.type_ == "Recreate",
        ..StatefulSetValidationOptions::default()
    };
    if !validate_stateful_set_spec(&old.spec, &FieldPath::new(""), pod_opts, set_opts).is_empty() {
        set_opts.skip_validate_pod_template_spec = true;
    }
    let sp = FieldPath::new("spec");
    errs.append(validate_stateful_set_spec(
        &new.spec, &sp, pod_opts, set_opts,
    ));
    // Declarative `+k8s:beta(since: "1.38")=+k8s:immutable`: `null` values.
    if !validate_selector_immutable(new.spec.selector.as_deref(), old.spec.selector.as_deref())
        .is_empty()
    {
        errs.push(FieldError::immutable(&sp.child("selector"), BadValue::Null));
    }
    if !rk_api_meta::semantic_eq(
        &new.spec.volume_claim_templates,
        &old.spec.volume_claim_templates,
    ) {
        errs.push(FieldError::immutable(
            &sp.child("volumeClaimTemplates"),
            BadValue::Null,
        ));
    }
    for (field, n, o) in [
        (
            "serviceName",
            &new.spec.service_name,
            &old.spec.service_name,
        ),
        (
            "podManagementPolicy",
            &new.spec.pod_management_policy,
            &old.spec.pod_management_policy,
        ),
    ] {
        errs.append(validate_declared_immutable(n, o, &sp.child(field)));
    }
    errs
}
