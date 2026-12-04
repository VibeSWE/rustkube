//! `scheduling.k8s.io/v1` defaulting: port of
//! `k8s.io/kubernetes/pkg/apis/scheduling/v1/defaults.go` (Kubernetes v1.37.3).

use crate::scheduling_v1::PriorityClass;

/// `PreemptLowerPriority` (`core.PreemptLowerPriority`).
pub const PREEMPT_LOWER_PRIORITY: &str = "PreemptLowerPriority";
/// `Never` (`core.PreemptNever`).
pub const PREEMPT_NEVER: &str = "Never";

/// `SetDefaults_PriorityClass`: a missing `preemptionPolicy` becomes
/// `PreemptLowerPriority`. Idempotent.
pub fn apply_defaults_priority_class(pc: &mut PriorityClass) {
    if pc.preemption_policy.is_none() {
        pc.preemption_policy = Some(PREEMPT_LOWER_PRIORITY.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_preemption_policy_once() {
        let mut pc = PriorityClass::default();
        apply_defaults_priority_class(&mut pc);
        assert_eq!(
            pc.preemption_policy.as_deref(),
            Some(PREEMPT_LOWER_PRIORITY)
        );
        pc.preemption_policy = Some(PREEMPT_NEVER.to_owned());
        apply_defaults_priority_class(&mut pc);
        assert_eq!(pc.preemption_policy.as_deref(), Some(PREEMPT_NEVER));
    }
}
