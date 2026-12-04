//! `TaintNodesByCondition` built-in admission plugin.
//!
//! Mirrors upstream `k8s.io/kubernetes/plugin/pkg/admission/nodetaint/admission.go`:
//! * On `Node` `Create`, ensures the `node.kubernetes.io/not-ready:NoSchedule`
//!   taint is present in `node.spec.taints` so pods are not scheduled onto a
//!   brand-new node before the node controller reconciles its `Ready` condition.
//! * Strictly idempotent.

use rk_api_core::Taint;

use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};
use crate::plugins::default_toleration_seconds::TAINT_NODE_NOT_READY;

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "TaintNodesByCondition";

/// Taint effect `NoSchedule`.
pub const TAINT_EFFECT_NO_SCHEDULE: &str = "NoSchedule";

/// Mutating phase of `TaintNodesByCondition`.
pub fn mutate(attrs: &AdmissionAttributes, obj: &mut AdmissionObject) {
    if attrs.operation != AdmissionOperation::Create || attrs.has_subresource() {
        return;
    }
    let Some(node) = obj.as_node_mut() else {
        return;
    };

    let already_tainted = node
        .spec
        .taints
        .iter()
        .any(|t| t.key == TAINT_NODE_NOT_READY && t.effect == TAINT_EFFECT_NO_SCHEDULE);

    if !already_tainted {
        node.spec.taints.push(Taint {
            key: TAINT_NODE_NOT_READY.to_owned(),
            value: String::new(),
            effect: TAINT_EFFECT_NO_SCHEDULE.to_owned(),
            time_added: None,
        });
    }
}
