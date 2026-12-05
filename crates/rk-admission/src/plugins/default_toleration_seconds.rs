//! `DefaultTolerationSeconds` built-in admission plugin.
//!
//! Mirrors upstream `k8s.io/kubernetes/plugin/pkg/admission/defaulttolerationseconds/admission.go`:
//! * On `Pod` `Create` and `Update`, injects `node.kubernetes.io/not-ready:NoExecute` and
//!   `node.kubernetes.io/unreachable:NoExecute` tolerations (default `300s`, configurable)
//!   unless the pod already specifies a toleration matching key (`== target_key` or empty)
//!   and effect (`== "NoExecute"` or empty) — matching upstream's key+effect check.
//! * Strictly idempotent.

use rk_api_core::Toleration;

use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "DefaultTolerationSeconds";

/// Well-known taint key for not-ready nodes.
pub const TAINT_NODE_NOT_READY: &str = "node.kubernetes.io/not-ready";

/// Well-known taint key for unreachable nodes.
pub const TAINT_NODE_UNREACHABLE: &str = "node.kubernetes.io/unreachable";

/// Taint effect `NoExecute`.
pub const TAINT_EFFECT_NO_EXECUTE: &str = "NoExecute";

/// Toleration operator `Exists`.
pub const TOLERATION_OP_EXISTS: &str = "Exists";

/// Default toleration duration in seconds (`300`).
pub const DEFAULT_TOLERATION_SECONDS: i64 = 300;

/// Returns `true` if `tol` matches `(target_key, NoExecute)` by key + effect
/// (upstream `defaulttolerationseconds/admission.go:144-154`).
#[inline]
fn matches_key_and_no_execute(tol: &Toleration, target_key: &str) -> bool {
    (tol.key == target_key || tol.key.is_empty())
        && (tol.effect == TAINT_EFFECT_NO_EXECUTE || tol.effect.is_empty())
}

/// Mutating phase of `DefaultTolerationSeconds` (`Pod` `Create` and `Update`).
pub fn mutate(
    attrs: &AdmissionAttributes,
    obj: &mut AdmissionObject,
    not_ready_seconds: i64,
    unreachable_seconds: i64,
) {
    if !attrs.is_core_resource("pods")
        || attrs.has_subresource()
        || !matches!(
            attrs.operation,
            AdmissionOperation::Create | AdmissionOperation::Update
        )
    {
        return;
    }
    let Some(pod) = obj.as_pod_mut() else {
        return;
    };

    let mut tolerates_not_ready = false;
    let mut tolerates_unreachable = false;
    for tol in &pod.spec.tolerations {
        if matches_key_and_no_execute(tol, TAINT_NODE_NOT_READY) {
            tolerates_not_ready = true;
        }
        if matches_key_and_no_execute(tol, TAINT_NODE_UNREACHABLE) {
            tolerates_unreachable = true;
        }
        if tolerates_not_ready && tolerates_unreachable {
            return;
        }
    }

    if !tolerates_not_ready {
        pod.spec.tolerations.push(Toleration {
            key: TAINT_NODE_NOT_READY.to_owned(),
            operator: TOLERATION_OP_EXISTS.to_owned(),
            value: String::new(),
            effect: TAINT_EFFECT_NO_EXECUTE.to_owned(),
            toleration_seconds: Some(not_ready_seconds),
        });
    }
    if !tolerates_unreachable {
        pod.spec.tolerations.push(Toleration {
            key: TAINT_NODE_UNREACHABLE.to_owned(),
            operator: TOLERATION_OP_EXISTS.to_owned(),
            value: String::new(),
            effect: TAINT_EFFECT_NO_EXECUTE.to_owned(),
            toleration_seconds: Some(unreachable_seconds),
        });
    }
}
