//! `LimitRanger` built-in admission plugin.
//!
//! Mirrors upstream `k8s.io/kubernetes/plugin/pkg/admission/limitranger/admission.go`:
//! * On `Pod` `Create` and `pods/resize` `Update` (exempting Pods whose
//!   `old_object.metadata.deletionTimestamp` is set, and skipping ordinary `Pod` `Update`s):
//!   - Applies namespace `LimitRange` `Container` `default` (limits) and
//!     `defaultRequest` (requests) values to every `container` and `initContainer`,
//!     recording defaulted resources in the `"kubernetes.io/limit-ranger"` annotation.
//!   - Enforces `min`, `max`, and `maxLimitRequestRatio` constraints for both
//!     `Container` and `Pod` `LimitRangeItem` types using exact [`rk_api_meta::Quantity`]
//!     ordering, exact 256-bit ratio arithmetic (rejecting `limit == 0` and unrepresentable
//!     overflows), restartable sidecar init container accounting, and Pod-level
//!     `spec.resources` overrides (`cpu`, `memory` per upstream v1.37.3).
//! * On `PersistentVolumeClaim` `Create` and `Update` (exempting deleting PVCs):
//!   - Enforces `PersistentVolumeClaim` `LimitRangeItem` `min` and `max` bounds against
//!     `pvc.spec.resources.requests`.

use std::collections::BTreeMap;

use rk_api_core::{Container, LimitRange, LimitRangeItem, PersistentVolumeClaim, Pod};
use rk_api_meta::{GroupResource, Quantity};

use crate::chain::{AdmissionPhase, StateNeeds};
use crate::error::AdmissionError;
use crate::lookup::ClusterStateLookup;
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "LimitRanger";

/// LimitRange item type applying to individual containers.
pub const LIMIT_TYPE_CONTAINER: &str = "Container";

/// LimitRange item type applying to aggregated pod resources.
pub const LIMIT_TYPE_POD: &str = "Pod";

/// LimitRange item type applying to PersistentVolumeClaims.
pub const LIMIT_TYPE_PVC: &str = "PersistentVolumeClaim";

/// Pod annotation recording resources defaulted by `LimitRanger`.
pub const LIMIT_RANGER_ANNOTATION: &str = "kubernetes.io/limit-ranger";

const NANOS_PER_UNIT: u128 = 1_000_000_000;

/// Exempts objects ONLY when `old_object` is present (never on `Create`) and
/// `old_object.metadata.deletionTimestamp` is set (matching upstream
/// `limitranger/admission.go:125-135`).
fn is_marked_for_deletion(attrs: &AdmissionAttributes, old_obj: Option<&AdmissionObject>) -> bool {
    attrs.operation != AdmissionOperation::Create
        && old_obj.is_some_and(|o| o.metadata().deletion_timestamp.is_some())
}

fn supports_pod_op(attrs: &AdmissionAttributes) -> bool {
    if !attrs.is_core_resource("pods") {
        return false;
    }
    match attrs.operation {
        AdmissionOperation::Create => !attrs.has_subresource(),
        AdmissionOperation::Update => attrs.subresource_str() == "resize",
        AdmissionOperation::Delete | AdmissionOperation::Connect => false,
    }
}

fn supports_pvc_op(attrs: &AdmissionAttributes) -> bool {
    attrs.is_core_resource("persistentvolumeclaims")
        && !attrs.has_subresource()
        && matches!(
            attrs.operation,
            AdmissionOperation::Create | AdmissionOperation::Update
        )
}

/// The [`StateNeeds`] of `LimitRanger` in `phase`: the namespace's
/// `LimitRange`s for exactly the requests [`mutate`] (Pod `Create`,
/// `pods/resize` `Update`) and [`validate`] (those plus PVC `Create` /
/// `Update`) act on.
#[must_use]
pub fn state_needs(phase: AdmissionPhase, attrs: &AdmissionAttributes) -> StateNeeds {
    let limit_ranges = match phase {
        AdmissionPhase::Mutate => supports_pod_op(attrs),
        AdmissionPhase::Validate => supports_pod_op(attrs) || supports_pvc_op(attrs),
    };
    StateNeeds {
        limit_ranges,
        ..StateNeeds::NONE
    }
}

/// Mutating phase of `LimitRanger`: applies `Container` defaults from all
/// `LimitRange` objects in the pod's namespace and emits the
/// `kubernetes.io/limit-ranger` annotation when defaults are applied.
pub fn mutate(
    attrs: &AdmissionAttributes,
    obj: &mut AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
) {
    if !supports_pod_op(attrs) || is_marked_for_deletion(attrs, old_obj) {
        return;
    }

    let Some(pod) = obj.as_pod_mut() else {
        return;
    };

    // The namespace borrow of `pod.metadata` ends with the (owned) lookup.
    let limit_ranges = state.get_limit_ranges(attrs.effective_namespace_in(&pod.metadata));
    if limit_ranges.is_empty() {
        return;
    }

    let mut annotation_entries = Vec::new();
    for lr in &limit_ranges {
        apply_limit_range_defaults_to_pod(pod, lr, &mut annotation_entries);
    }

    if !annotation_entries.is_empty() {
        let val = format!("LimitRanger plugin set: {}", annotation_entries.join("; "));
        pod.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(LIMIT_RANGER_ANNOTATION.to_owned(), val);
    }
}

/// Upstream `SetDefaults_LimitRangeItem` (`pkg/apis/core/v1/defaults.go`):
/// for a `Container` item, `default` falls back to `max`, then
/// `defaultRequest` to `default`, then to `min` (per resource, never
/// overriding a stated value). Idempotent.
pub fn set_defaults_limit_range_item(item: &mut LimitRangeItem) {
    if item.type_ != LIMIT_TYPE_CONTAINER {
        return;
    }
    let mut default = item.default.take().unwrap_or_default();
    let mut default_request = item.default_request.take().unwrap_or_default();
    for (k, v) in item.max.iter().flatten() {
        default.entry(k.clone()).or_insert_with(|| v.clone());
    }
    for (k, v) in &default {
        default_request
            .entry(k.clone())
            .or_insert_with(|| v.clone());
    }
    for (k, v) in item.min.iter().flatten() {
        default_request
            .entry(k.clone())
            .or_insert_with(|| v.clone());
    }
    // Go's empty (`omitempty`) maps serialize like absent ones.
    item.default = (!default.is_empty()).then_some(default);
    item.default_request = (!default_request.is_empty()).then_some(default_request);
}

/// Upstream `SetObjectDefaults_LimitRange`: [`set_defaults_limit_range_item`]
/// plus the milli round-up of every resource list of every item.
pub fn apply_defaults_limit_range(lr: &mut LimitRange) {
    for item in lr.spec.limits.iter_mut().flatten() {
        set_defaults_limit_range_item(item);
        for list in [
            item.max.as_mut(),
            item.min.as_mut(),
            item.default.as_mut(),
            item.default_request.as_mut(),
            item.max_limit_request_ratio.as_mut(),
        ] {
            rk_api_core::defaults::apply_defaults_resource_list(list);
        }
    }
}

fn has_key(list: Option<&BTreeMap<String, Quantity>>, key: &str) -> bool {
    list.is_some_and(|m| m.contains_key(key))
}

/// Merges the `Container` defaults of `lr` into `default_limits` /
/// `default_requests` (later items override earlier ones per resource).
///
/// A `LimitRange` stored before scheme defaulting (or evaluated directly)
/// still derives `default` / `defaultRequest` from `max` / `min` exactly
/// like the API server would have: per item, the pairs
/// [`set_defaults_limit_range_item`] yields on a defaulted copy, read in
/// place instead of cloning the item's five resource lists:
/// * `default` = stated `default`, then `max` for the other resources;
/// * `defaultRequest` = stated `defaultRequest`, then that effective
///   `default`, then `min` for the resources none of them name.
fn collect_container_defaults(
    lr: &LimitRange,
    default_limits: &mut BTreeMap<String, Quantity>,
    default_requests: &mut BTreeMap<String, Quantity>,
) {
    for item in lr.spec.limits.iter().flatten() {
        if item.type_ != LIMIT_TYPE_CONTAINER {
            continue;
        }
        let default = item.default.as_ref();
        let max = item.max.as_ref();
        let request = item.default_request.as_ref();
        let effective_default = move || {
            default.into_iter().flatten().chain(
                max.into_iter()
                    .flatten()
                    .filter(move |&(k, _)| !has_key(default, k)),
            )
        };
        let from_min = item
            .min
            .iter()
            .flatten()
            .filter(|&(k, _)| !has_key(request, k) && !has_key(default, k) && !has_key(max, k));
        for (k, v) in request
            .into_iter()
            .flatten()
            .chain(effective_default().filter(|&(k, _)| !has_key(request, k)))
            .chain(from_min)
        {
            default_requests.insert(k.clone(), v.clone());
        }
        for (k, v) in effective_default() {
            default_limits.insert(k.clone(), v.clone());
        }
    }
}

fn apply_limit_range_defaults_to_pod(
    pod: &mut Pod,
    lr: &LimitRange,
    annotations: &mut Vec<String>,
) {
    let mut default_limits: BTreeMap<String, Quantity> = BTreeMap::new();
    let mut default_requests: BTreeMap<String, Quantity> = BTreeMap::new();
    collect_container_defaults(lr, &mut default_limits, &mut default_requests);

    if default_limits.is_empty() && default_requests.is_empty() {
        return;
    }

    for c in pod.spec.containers.iter_mut().flatten() {
        apply_container_defaults(
            c,
            &default_limits,
            &default_requests,
            "container",
            annotations,
        );
    }
    for c in &mut pod.spec.init_containers {
        apply_container_defaults(
            c,
            &default_limits,
            &default_requests,
            "init container",
            annotations,
        );
    }
}

fn apply_container_defaults(
    container: &mut Container,
    default_limits: &BTreeMap<String, Quantity>,
    default_requests: &BTreeMap<String, Quantity>,
    kind_label: &str,
    annotations: &mut Vec<String>,
) {
    let mut set_limits = Vec::new();
    let mut set_requests = Vec::new();

    // 1. Default limits from `item.default`.
    if !default_limits.is_empty() {
        let limits = container.resources.limits.get_or_insert_with(BTreeMap::new);
        for (res, qty) in default_limits {
            if !limits.contains_key(res) {
                limits.insert(res.clone(), qty.clone());
                set_limits.push(res.clone());
            }
        }
    }

    // 2. Default requests from `item.default_request`.
    if !default_requests.is_empty() {
        let requests = container
            .resources
            .requests
            .get_or_insert_with(BTreeMap::new);
        for (res, qty) in default_requests {
            if !requests.contains_key(res) {
                requests.insert(res.clone(), qty.clone());
                set_requests.push(res.clone());
            }
        }
    }

    // 3. Upstream fallback: if a resource has a limit (either user-supplied or
    // defaulted above) and `default_limits` mentions it, fill missing request
    // from that limit.
    if !default_limits.is_empty() {
        if let Some(limits) = container.resources.limits.as_ref() {
            let requests = container
                .resources
                .requests
                .get_or_insert_with(BTreeMap::new);
            for res in default_limits.keys() {
                if !requests.contains_key(res) {
                    if let Some(lim) = limits.get(res) {
                        requests.insert(res.clone(), lim.clone());
                        set_requests.push(res.clone());
                    }
                }
            }
        }
    }

    if !set_requests.is_empty() {
        set_requests.sort_unstable();
        set_requests.dedup();
        annotations.push(format!(
            "{} request for {kind_label} {}",
            set_requests.join(", "),
            container.name
        ));
    }
    if !set_limits.is_empty() {
        set_limits.sort_unstable();
        set_limits.dedup();
        annotations.push(format!(
            "{} limit for {kind_label} {}",
            set_limits.join(", "),
            container.name
        ));
    }

    // Keep resource quantities normalized to milli-scale so re-running
    // `BuiltinDefaulting` + `LimitRanger` stays strictly idempotent.
    rk_api_core::defaults::apply_defaults_resource_list(container.resources.limits.as_mut());
    rk_api_core::defaults::apply_defaults_resource_list(container.resources.requests.as_mut());
}

/// Validating phase of `LimitRanger`: checks `Container` and `Pod` `min`,
/// `max`, and `maxLimitRequestRatio` constraints on `Pod` (`Create` and
/// `pods/resize` `Update`), and `PersistentVolumeClaim` `min`/`max` storage
/// bounds on `PVC` (`Create` and `Update`).
pub fn validate(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
) -> Result<(), AdmissionError> {
    if is_marked_for_deletion(attrs, old_obj) {
        return Ok(());
    }

    if supports_pod_op(attrs) {
        let Some(pod) = obj.as_pod() else {
            return Ok(());
        };
        let namespace = attrs.effective_namespace(obj);
        let pod_name = attrs.effective_name(obj);
        let limit_ranges = state.get_limit_ranges(namespace);
        if limit_ranges.is_empty() {
            return Ok(());
        }

        let mut violations = Vec::new();
        for lr in &limit_ranges {
            for item in lr.spec.limits.iter().flatten() {
                if item.type_ == LIMIT_TYPE_CONTAINER {
                    validate_containers_against_item(pod, item, &mut violations);
                } else if item.type_ == LIMIT_TYPE_POD {
                    validate_pod_against_item(pod, pod_name, item, &mut violations)?;
                }
            }
        }

        if !violations.is_empty() {
            let msg = aggregate(&violations);
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "pods"),
                pod_name,
                &msg,
            ));
        }
        return Ok(());
    }

    if supports_pvc_op(attrs) {
        let Some(pvc) = obj.as_pvc() else {
            return Ok(());
        };
        let namespace = attrs.effective_namespace(obj);
        let pvc_name = attrs.effective_name(obj);
        let limit_ranges = state.get_limit_ranges(namespace);
        if limit_ranges.is_empty() {
            return Ok(());
        }

        let mut violations = Vec::new();
        for lr in &limit_ranges {
            for item in lr.spec.limits.iter().flatten() {
                if item.type_ == LIMIT_TYPE_PVC {
                    validate_pvc_against_item(pvc, item, &mut violations);
                }
            }
        }

        if !violations.is_empty() {
            let msg = aggregate(&violations);
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "persistentvolumeclaims"),
                pvc_name,
                &msg,
            ));
        }
    }

    Ok(())
}

fn validate_pvc_against_item(
    pvc: &PersistentVolumeClaim,
    item: &LimitRangeItem,
    violations: &mut Vec<String>,
) {
    let requests = pvc.spec.resources.requests.as_ref();
    if let Some(mins) = item.min.as_ref() {
        for (res, min_qty) in mins {
            match requests.and_then(|m| m.get(res)) {
                None => violations.push(format!(
                    "minimum {res} usage per {LIMIT_TYPE_PVC} is {min_qty}.  No request is specified"
                )),
                Some(req) if req < min_qty => violations.push(format!(
                    "minimum {res} usage per {LIMIT_TYPE_PVC} is {min_qty}, but request is {req}"
                )),
                Some(_) => {}
            }
        }
    }

    if let Some(maxes) = item.max.as_ref() {
        for (res, max_qty) in maxes {
            match requests.and_then(|m| m.get(res)) {
                None => violations.push(format!(
                    "maximum {res} usage per {LIMIT_TYPE_PVC} is {max_qty}.  No request is specified"
                )),
                Some(req) if req > max_qty => violations.push(format!(
                    "maximum {res} usage per {LIMIT_TYPE_PVC} is {max_qty}, but request is {req}"
                )),
                Some(_) => {}
            }
        }
    }
}

fn validate_containers_against_item(
    pod: &Pod,
    item: &LimitRangeItem,
    violations: &mut Vec<String>,
) {
    for container in pod
        .spec
        .containers
        .iter()
        .flatten()
        .chain(&pod.spec.init_containers)
    {
        let requests = container.resources.requests.as_ref();
        let limits = container.resources.limits.as_ref();
        verify_constraints(LIMIT_TYPE_CONTAINER, requests, limits, item, violations);
    }
}

fn validate_pod_against_item(
    pod: &Pod,
    pod_name: &str,
    item: &LimitRangeItem,
    violations: &mut Vec<String>,
) -> Result<(), AdmissionError> {
    let (pod_requests, pod_limits) = compute_pod_resource_totals(pod, pod_name)?;
    verify_constraints(
        LIMIT_TYPE_POD,
        Some(&pod_requests),
        Some(&pod_limits),
        item,
        violations,
    );
    Ok(())
}

/// `utilerrors.NewAggregate(errs).Error()`: one distinct message as is,
/// several deduplicated as `[a, b]`.
fn aggregate(violations: &[String]) -> String {
    let mut seen: Vec<&str> = Vec::with_capacity(violations.len());
    for v in violations {
        if !seen.contains(&v.as_str()) {
            seen.push(v);
        }
    }
    match seen.as_slice() {
        [one] => (*one).to_owned(),
        many => format!("[{}]", many.join(", ")),
    }
}

fn verify_constraints(
    scope: &str,
    requests: Option<&BTreeMap<String, Quantity>>,
    limits: Option<&BTreeMap<String, Quantity>>,
    item: &LimitRangeItem,
    violations: &mut Vec<String>,
) {
    // Upstream `minConstraint` / `maxConstraint` report at most one error
    // per resource: the first failing check, in this order.
    if let Some(mins) = item.min.as_ref() {
        for (res, min_qty) in mins {
            let req = requests.and_then(|m| m.get(res));
            let lim = limits.and_then(|m| m.get(res));
            let msg = match (req, lim) {
                (None, _) => Some(format!(
                    "minimum {res} usage per {scope} is {min_qty}.  No request is specified"
                )),
                (Some(req), _) if req < min_qty => Some(format!(
                    "minimum {res} usage per {scope} is {min_qty}, but request is {req}"
                )),
                (_, Some(lim)) if lim < min_qty => Some(format!(
                    "minimum {res} usage per {scope} is {min_qty}, but limit is {lim}"
                )),
                _ => None,
            };
            violations.extend(msg);
        }
    }

    if let Some(maxes) = item.max.as_ref() {
        for (res, max_qty) in maxes {
            let req = requests.and_then(|m| m.get(res));
            let lim = limits.and_then(|m| m.get(res));
            let msg = match (lim, req) {
                (None, _) => Some(format!(
                    "maximum {res} usage per {scope} is {max_qty}.  No limit is specified"
                )),
                (Some(lim), _) if lim > max_qty => Some(format!(
                    "maximum {res} usage per {scope} is {max_qty}, but limit is {lim}"
                )),
                (_, Some(req)) if req > max_qty => Some(format!(
                    "maximum {res} usage per {scope} is {max_qty}, but request is {req}"
                )),
                _ => None,
            };
            violations.extend(msg);
        }
    }

    if let Some(ratios) = item.max_limit_request_ratio.as_ref() {
        for (res, max_ratio) in ratios {
            verify_ratio(scope, res, requests, limits, max_ratio, violations);
        }
    }
}

fn verify_ratio(
    scope: &str,
    res: &str,
    requests: Option<&BTreeMap<String, Quantity>>,
    limits: Option<&BTreeMap<String, Quantity>>,
    max_ratio: &Quantity,
    violations: &mut Vec<String>,
) {
    let zero = Quantity::default();
    let Some(req) = requests.and_then(|m| m.get(res)).filter(|q| *q > &zero) else {
        violations.push(format!(
            "{res} max limit to request ratio per {scope} is {max_ratio}, but no request is specified or request is 0"
        ));
        return;
    };
    let Some(lim) = limits.and_then(|m| m.get(res)).filter(|q| *q > &zero) else {
        violations.push(format!(
            "{res} max limit to request ratio per {scope} is {max_ratio}, but no limit is specified or limit is 0"
        ));
        return;
    };

    match ratio_exceeds(req, lim, max_ratio) {
        Ok(true) => violations.push(format!(
            "{res} max limit to request ratio per {scope} is {max_ratio}, but provided ratio is {:.6}",
            display_ratio(lim, req)
        )),
        Ok(false) => {}
        Err(reason) => violations.push(format!(
            "{res} max limit to request ratio per {scope} is {max_ratio}, but ratio could not be verified: {reason}"
        )),
    }
}

/// `limit / request` as upstream prints it (`%f`); display only, the
/// verdict is [`ratio_exceeds`]'s exact comparison.
#[allow(clippy::cast_precision_loss)]
fn display_ratio(lim: &Quantity, req: &Quantity) -> f64 {
    match (lim.as_nanos_i128(), req.as_nanos_i128()) {
        (Some(l), Some(r)) if r != 0 => l as f64 / r as f64,
        _ => f64::INFINITY,
    }
}

/// Exact 128×128 → 256-bit unsigned product `(hi, lo)`, overflow-free for all `u128`.
fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let mask = u128::from(u64::MAX);
    let a_lo = a & mask;
    let a_hi = a >> 64;
    let b_lo = b & mask;
    let b_hi = b >> 64;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid = (p0 >> 64) + (p1 & mask) + (p2 & mask);
    let lo = (p0 & mask) | ((mid & mask) << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
    (hi, lo)
}

/// Exact overflow-safe check for `lim / req > max_ratio` (i.e. `lim > req * max_ratio`).
///
/// Fails closed (`Err`) if any quantity exceeds `i128` nano-unit representation so an
/// unenforceable ratio check is NEVER silently accepted.
fn ratio_exceeds(
    req: &Quantity,
    lim: &Quantity,
    max_ratio: &Quantity,
) -> Result<bool, &'static str> {
    let zero = Quantity::default();
    if req <= &zero || lim <= &zero || max_ratio < &zero {
        return Ok(true);
    }

    let (Some(req_n), Some(lim_n), Some(ratio_n)) = (
        req.as_nanos_i128(),
        lim.as_nanos_i128(),
        max_ratio.as_nanos_i128(),
    ) else {
        return Err("quantity exceeds representable nano-unit precision");
    };

    if req_n <= 0 || lim_n <= 0 || ratio_n < 0 {
        return Ok(true);
    }

    let lhs = mul_u128_wide(lim_n.unsigned_abs(), NANOS_PER_UNIT);
    let rhs = mul_u128_wide(req_n.unsigned_abs(), ratio_n.unsigned_abs());
    Ok(lhs > rhs)
}

/// Upstream v1.37.3 `limitranger/admission.go:677-689`: Pod-level `spec.resources`
/// overrides ONLY `cpu` and `memory` (NOT `hugepages-*`).
fn is_supported_pod_level_resource(name: &str) -> bool {
    name == "cpu" || name == "memory"
}

/// Computes effective Pod requests and limits matching upstream Kubernetes v1.37.3
/// (`podRequests` / `podLimits` in `limitranger/admission.go:574-675`):
/// * Regular containers are summed.
/// * Restartable sidecar init containers (`restartPolicy == Some("Always")`) run
///   concurrently with app containers and subsequent init containers, so they are
///   added to BOTH the cumulative container total AND the running sidecar sum.
/// * Non-restartable init containers run one at a time alongside already-started
///   sidecars (`max(init_max, restartable_init + init_i)`), and final pod usage is
///   `max(container_total, init_max)`.
/// * Explicit Pod-level `spec.resources` overrides supported resources
///   (`cpu`, `memory`).
type ResourceMap = BTreeMap<String, Quantity>;

fn compute_pod_resource_totals(
    pod: &Pod,
    pod_name: &str,
) -> Result<(ResourceMap, ResourceMap), AdmissionError> {
    let mut reqs: BTreeMap<String, Quantity> = BTreeMap::new();
    let mut lims: BTreeMap<String, Quantity> = BTreeMap::new();

    for c in pod.spec.containers.iter().flatten() {
        accumulate_sum(&mut reqs, c.resources.requests.as_ref(), pod_name)?;
        accumulate_sum(&mut lims, c.resources.limits.as_ref(), pod_name)?;
    }

    let mut restartable_init_reqs: BTreeMap<String, Quantity> = BTreeMap::new();
    let mut init_max_reqs: BTreeMap<String, Quantity> = BTreeMap::new();
    let mut restartable_init_lims: BTreeMap<String, Quantity> = BTreeMap::new();
    let mut init_max_lims: BTreeMap<String, Quantity> = BTreeMap::new();

    for c in &pod.spec.init_containers {
        let is_sidecar = c.restart_policy.as_deref() == Some("Always");
        if is_sidecar {
            accumulate_sum(&mut reqs, c.resources.requests.as_ref(), pod_name)?;
            accumulate_sum(
                &mut restartable_init_reqs,
                c.resources.requests.as_ref(),
                pod_name,
            )?;
            accumulate_max(&mut init_max_reqs, Some(&restartable_init_reqs));

            accumulate_sum(&mut lims, c.resources.limits.as_ref(), pod_name)?;
            accumulate_sum(
                &mut restartable_init_lims,
                c.resources.limits.as_ref(),
                pod_name,
            )?;
            accumulate_max(&mut init_max_lims, Some(&restartable_init_lims));
        } else {
            let mut tmp_reqs = restartable_init_reqs.clone();
            accumulate_sum(&mut tmp_reqs, c.resources.requests.as_ref(), pod_name)?;
            accumulate_max(&mut init_max_reqs, Some(&tmp_reqs));

            let mut tmp_lims = restartable_init_lims.clone();
            accumulate_sum(&mut tmp_lims, c.resources.limits.as_ref(), pod_name)?;
            accumulate_max(&mut init_max_lims, Some(&tmp_lims));
        }
    }

    accumulate_max(&mut reqs, Some(&init_max_reqs));
    accumulate_max(&mut lims, Some(&init_max_lims));

    if let Some(pod_res) = pod.spec.resources.as_deref() {
        if let Some(pod_reqs) = pod_res.requests.as_ref() {
            for (name, qty) in pod_reqs {
                if is_supported_pod_level_resource(name) {
                    reqs.insert(name.clone(), qty.clone());
                }
            }
        }
        if let Some(pod_lims) = pod_res.limits.as_ref() {
            for (name, qty) in pod_lims {
                if is_supported_pod_level_resource(name) {
                    lims.insert(name.clone(), qty.clone());
                }
            }
        }
    }

    Ok((reqs, lims))
}

fn accumulate_sum(
    totals: &mut BTreeMap<String, Quantity>,
    list: Option<&BTreeMap<String, Quantity>>,
    pod_name: &str,
) -> Result<(), AdmissionError> {
    let Some(map) = list else {
        return Ok(());
    };
    for (k, v) in map {
        if let Some(existing) = totals.get_mut(k) {
            let Some(sum) = existing.checked_add(v) else {
                let msg = format!(
                    "resource {k} total overflows representable Quantity while evaluating LimitRange"
                );
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "pods"),
                    pod_name,
                    &msg,
                ));
            };
            *existing = sum;
        } else {
            totals.insert(k.clone(), v.clone());
        }
    }
    Ok(())
}

fn accumulate_max(
    totals: &mut BTreeMap<String, Quantity>,
    list: Option<&BTreeMap<String, Quantity>>,
) {
    let Some(map) = list else {
        return;
    };
    for (k, v) in map {
        if let Some(existing) = totals.get_mut(k) {
            if v > existing {
                *existing = v.clone();
            }
        } else {
            totals.insert(k.clone(), v.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rk_api_core::{
        Container, LimitRange, LimitRangeItem, LimitRangeSpec, Pod, PodSpec, ResourceRequirements,
    };
    use rk_api_meta::Quantity;

    use super::{
        LIMIT_TYPE_CONTAINER, LIMIT_TYPE_POD, collect_container_defaults,
        compute_pod_resource_totals, is_supported_pod_level_resource, mul_u128_wide,
        set_defaults_limit_range_item,
    };

    fn qty(s: &str) -> Quantity {
        s.parse::<Quantity>().expect("valid quantity")
    }

    fn res_map(pairs: &[(&str, &str)]) -> BTreeMap<String, Quantity> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), qty(v)))
            .collect()
    }

    type Defaults = (BTreeMap<String, Quantity>, BTreeMap<String, Quantity>);

    /// The pre-round-2 derivation (clone each `Container` item, run
    /// `set_defaults_limit_range_item`, copy its `default` /
    /// `defaultRequest`), kept as the reference.
    fn reference_container_defaults(lr: &LimitRange) -> Defaults {
        let mut default_limits = BTreeMap::new();
        let mut default_requests = BTreeMap::new();
        for stored in lr.spec.limits.iter().flatten() {
            if stored.type_ == LIMIT_TYPE_CONTAINER {
                let mut item = stored.clone();
                set_defaults_limit_range_item(&mut item);
                if let Some(reqs) = item.default_request.as_ref() {
                    for (k, v) in reqs {
                        default_requests.insert(k.clone(), v.clone());
                    }
                }
                if let Some(lims) = item.default.as_ref() {
                    for (k, v) in lims {
                        default_limits.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (default_limits, default_requests)
    }

    #[test]
    fn container_defaults_match_cloning_reference() {
        const EMPTY: &[&str] = &[];
        const CPU: &[&str] = &["cpu"];
        const MEMORY: &[&str] = &["memory"];
        const BOTH: &[&str] = &["cpu", "memory"];
        let shapes: [Option<&[&str]>; 5] = [None, Some(EMPTY), Some(CPU), Some(MEMORY), Some(BOTH)];
        // Values unique per list, so any wrong fallback source shows.
        let list = |shape: Option<&[&str]>, cpu: &str, memory: &str| {
            shape.map(|keys| {
                keys.iter()
                    .map(|&k| (k.to_owned(), qty(if k == "cpu" { cpu } else { memory })))
                    .collect::<BTreeMap<String, Quantity>>()
            })
        };
        let mut items = Vec::new();
        for max in shapes {
            for min in shapes {
                for default in shapes {
                    for request in shapes {
                        items.push(LimitRangeItem {
                            type_: LIMIT_TYPE_CONTAINER.to_owned(),
                            max: list(max, "4", "4Gi"),
                            min: list(min, "1", "1Gi"),
                            default: list(default, "3", "3Gi"),
                            default_request: list(request, "2", "2Gi"),
                            max_limit_request_ratio: None,
                        });
                    }
                }
            }
        }
        assert_eq!(items.len(), 625);
        let lr_of = |limits: Vec<LimitRangeItem>| LimitRange {
            spec: LimitRangeSpec {
                limits: Some(limits),
            },
            ..LimitRange::default()
        };
        let check = |lr: &LimitRange| {
            let mut limits = BTreeMap::new();
            let mut requests = BTreeMap::new();
            collect_container_defaults(lr, &mut limits, &mut requests);
            assert_eq!(
                (limits, requests),
                reference_container_defaults(lr),
                "{lr:?}"
            );
        };
        for item in &items {
            check(&lr_of(vec![item.clone()]));
        }
        // Later items override earlier ones; non-`Container` items never count.
        for chunk in items.chunks(3) {
            let mut limits = chunk.to_vec();
            limits.push(LimitRangeItem {
                type_: LIMIT_TYPE_POD.to_owned(),
                max: list(Some(CPU), "9", "9Gi"),
                default: list(Some(MEMORY), "8", "8Gi"),
                ..LimitRangeItem::default()
            });
            check(&lr_of(limits));
        }
        check(&lr_of(items.iter().rev().cloned().collect()));
        check(&lr_of(Vec::new()));
        check(&LimitRange::default());
    }

    #[test]
    fn mul_u128_wide_exact_at_extremes() {
        assert_eq!(mul_u128_wide(0, u128::MAX), (0, 0));
        assert_eq!(mul_u128_wide(1, u128::MAX), (0, u128::MAX));
        // (2^128 - 1)^2 = (2^128 - 2) * 2^128 + 1
        assert_eq!(mul_u128_wide(u128::MAX, u128::MAX), (u128::MAX - 1, 1));
    }

    #[test]
    fn pod_level_override_applies_only_to_cpu_and_memory_not_hugepages() {
        assert!(is_supported_pod_level_resource("cpu"));
        assert!(is_supported_pod_level_resource("memory"));
        assert!(!is_supported_pod_level_resource("hugepages-2Mi"));
        assert!(!is_supported_pod_level_resource("hugepages-1Gi"));
        assert!(!is_supported_pod_level_resource("ephemeral-storage"));

        let c1 = Container {
            name: "c1".to_owned(),
            resources: ResourceRequirements {
                requests: Some(res_map(&[
                    ("cpu", "500m"),
                    ("memory", "256Mi"),
                    ("hugepages-2Mi", "4Mi"),
                ])),
                limits: Some(res_map(&[
                    ("cpu", "500m"),
                    ("memory", "256Mi"),
                    ("hugepages-2Mi", "4Mi"),
                ])),
                ..ResourceRequirements::default()
            },
            ..Container::default()
        };
        let c2 = Container {
            name: "c2".to_owned(),
            resources: ResourceRequirements {
                requests: Some(res_map(&[
                    ("cpu", "500m"),
                    ("memory", "256Mi"),
                    ("hugepages-2Mi", "2Mi"),
                ])),
                limits: Some(res_map(&[
                    ("cpu", "500m"),
                    ("memory", "256Mi"),
                    ("hugepages-2Mi", "2Mi"),
                ])),
                ..ResourceRequirements::default()
            },
            ..Container::default()
        };

        let pod = Pod {
            spec: PodSpec {
                containers: Some(vec![c1, c2]),
                resources: Some(Box::new(ResourceRequirements {
                    requests: Some(res_map(&[
                        ("cpu", "2"),
                        ("memory", "1Gi"),
                        ("hugepages-2Mi", "100Mi"),
                    ])),
                    limits: Some(res_map(&[
                        ("cpu", "3"),
                        ("memory", "2Gi"),
                        ("hugepages-2Mi", "100Mi"),
                    ])),
                    ..ResourceRequirements::default()
                })),
                ..PodSpec::default()
            },
            ..Pod::default()
        };

        let (reqs, lims) = compute_pod_resource_totals(&pod, "p").expect("compute totals");
        // CPU and memory are overridden by Pod-level spec.resources.
        assert_eq!(reqs.get("cpu"), Some(&qty("2")));
        assert_eq!(reqs.get("memory"), Some(&qty("1Gi")));
        assert_eq!(lims.get("cpu"), Some(&qty("3")));
        assert_eq!(lims.get("memory"), Some(&qty("2Gi")));
        // hugepages-2Mi stays container-summed (4Mi + 2Mi = 6Mi), NOT overridden to 100Mi.
        assert_eq!(reqs.get("hugepages-2Mi"), Some(&qty("6Mi")));
        assert_eq!(lims.get("hugepages-2Mi"), Some(&qty("6Mi")));
    }
}
