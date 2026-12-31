//! Container restart decisions shared by the kubelet and Pod status validation.

use crate::core_v1 as v1;

/// Container `restartPolicy` decision after an exit with `code` (pod-level policy).
#[must_use]
pub fn should_restart(policy: &str, code: i32) -> bool {
    match policy {
        "Never" => false,
        "OnFailure" => code != 0,
        _ => true,
    }
}

/// Upstream `podutil.FindMatchingContainerRestartRule`: the first rule whose
/// `exitCodes` requirement matches `exit_code` (`In` / `NotIn`).
#[must_use]
pub fn find_matching_container_restart_rule(
    container: &v1::Container,
    exit_code: i32,
) -> Option<&v1::ContainerRestartRule> {
    container.restart_policy_rules.iter().find(|rule| {
        let Some(exit_codes) = rule.exit_codes.as_deref() else {
            return false;
        };
        let matched = exit_codes.values.contains(&exit_code);
        match exit_codes.operator.as_str() {
            "In" => matched,
            "NotIn" => !matched,
            _ => false,
        }
    })
}

/// Kubernetes `ContainerShouldRestart` with the default v1.38 feature gates.
/// A matching restart rule takes precedence over the container policy,
/// which in turn overrides the pod policy.
#[must_use]
pub fn container_should_restart(
    container: &v1::Container,
    pod: &v1::PodSpec,
    exit_code: i32,
) -> bool {
    restart_after_exit(container, &pod.restart_policy, exit_code)
}

/// Apply rules only when a real exit code is available.
#[must_use]
pub fn restart_after_exit(c: &v1::Container, pod_policy: &str, code: i32) -> bool {
    if let Some(policy) = c.restart_policy.as_deref() {
        if find_matching_container_restart_rule(c, code)
            .is_some_and(|r| r.action == "Restart" || r.action == "RestartAllContainers")
        {
            return true;
        }
        match policy {
            "Always" => return true,
            "OnFailure" => return code != 0,
            "Never" => return false,
            _ => {}
        }
    }
    should_restart(pod_policy, code)
}

/// Upstream `AllContainersCouldRestart` (`pkg/api/v1/pod/util.go:494-513`).
#[must_use]
pub fn all_containers_could_restart(spec: &v1::PodSpec) -> bool {
    spec.init_containers
        .iter()
        .chain(spec.containers.as_deref().unwrap_or_default())
        .any(|c| {
            c.restart_policy_rules
                .iter()
                .any(|r| r.action == "RestartAllContainers")
        })
}
