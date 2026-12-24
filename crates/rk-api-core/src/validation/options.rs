//! `PodValidationOptions` and the checks on the stored object that relax it
//! (`pkg/apis/core/validation/pod_validation_options.go`, Kubernetes v1.38.0).

use std::collections::BTreeMap;

use rk_api_meta::Quantity;
use rk_api_meta::validation::{FieldPath, is_valid_label_value, validate_label_selector};

use super::pod::{POD_DELETION_COST, validate_match_label_keys};
use super::resources::{is_huge_page, is_huge_page_value_divisible};
use crate::core_v1::{Pod, PodSpec, PodTemplateSpec, ResourceRequirements, SecurityContext};

/// The subset of upstream `PodValidationOptions` whose answer differs
/// between a Pod and a pod template; everything else follows the v1.38
/// default feature-gate set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PodValidationOptions {
    /// `opts.ResourceIsPod`: the spec belongs to a `Pod` (not a workload
    /// template). With `hostNetwork: true`, a template may leave `hostPort`
    /// unset (`0`) because `SetDefaults_Pod` fills it from `containerPort`
    /// when the Pod is created (`validatePodHostNetworkDeps`).
    pub resource_is_pod: bool,
    /// `opts.AllowInvalidLabelValueInRequiredNodeAffinity`: skip the
    /// label-value check on `requiredDuringSchedulingIgnoredDuringExecution`
    /// match-expression values. Only ever `true` on update, when the *old*
    /// pod already held such a value (see [`Self::for_pod_update`]).
    pub allow_invalid_label_value_in_required_node_affinity: bool,
    /// `opts.AllowIndivisibleHugePagesValues`: skip the "multiple of the
    /// page size" check on `hugepages-<size>` quantities. Only ever `true`
    /// on update, when the *old* pod already held such a value (see
    /// [`Self::for_pod_update`]).
    pub allow_indivisible_hugepages: bool,
    /// `opts.AllowInvalidPodDeletionCost`: skip the
    /// `controller.kubernetes.io/pod-deletion-cost` check. Only ever `true`
    /// on update / `/status` update when the *old* pod already persisted an
    /// invalid deletion-cost annotation (`pod_validation_options.go`, see
    /// [`Self::for_pod_update`]).
    pub allow_invalid_pod_deletion_cost: bool,
    /// `opts.AllowInvalidTopologySpreadConstraintLabelSelector`: skip the
    /// `labelSelector` check on `topologySpreadConstraints`. Only ever `true`
    /// on update when the *old* pod already persisted an invalid selector
    /// (`pod_validation_options.go`).
    pub allow_invalid_topology_spread_constraint_label_selector: bool,
    /// `opts.OldPodViolatesMatchLabelKeysValidation`: switch
    /// `topologySpreadConstraints[*].matchLabelKeys` validation from preferred
    /// (`ValidateMatchLabelKeysAndMismatchLabelKeys`) to legacy
    /// (`ValidateMatchLabelKeysInTopologySpread`) on update when the *old*
    /// pod/template failed preferred validation (`pod_validation_options.go`,
    /// `validation.go`).
    pub old_pod_violates_match_label_keys_validation: bool,
    /// `opts.AllowUserNamespacesHostNetworkSupport`: permit `hostNetwork: true`
    /// with `hostUsers: false`. Default `false` in v1.38 (`UserNamespacesHostNetworkSupport`
    /// is alpha/off); `true` on update only when the *old* pod already used both
    /// (`pod_validation_options.go`).
    pub allow_user_namespaces_host_network_support: bool,
    /// `opts.AllowUserNamespacesWithVolumeDevices`: permit `volumeDevices`
    /// with `hostUsers: false` on update when the *old* pod/template already
    /// persisted both (`pod_validation_options.go`,
    /// `validation.go`).
    pub allow_user_namespaces_with_volume_devices: bool,
    /// `opts.AllowExistingRestartContainerForNonSidecarInitContainer`: permit
    /// `resizePolicy[*].restartPolicy: RestartContainer` on non-sidecar init
    /// containers on update when the *old* pod already persisted it
    /// (`pod_validation_options.go`).
    pub allow_existing_restart_container_for_non_sidecar_init_container: bool,
    /// `opts.AllowSysAdminWhenPrivilegeEscalationFalse`: permit
    /// `allowPrivilegeEscalation: false` together with `CAP_SYS_ADMIN` on
    /// update when the *old* pod/template already persisted it
    /// (`pod_validation_options.go`, `validation.go`).
    pub allow_sys_admin_when_privilege_escalation_false: bool,
    /// `opts.AllowInitContainerLimitsExceedingPodLimits`: permit an init
    /// container limit above the pod-level limit of the same resource. Since
    /// v1.38 (`PodLevelResourcesFixInitContainerLimits`) `true` only on
    /// update, when the *old* spec already had one.
    pub allow_init_container_limits_exceeding_pod_limits: bool,
}

impl PodValidationOptions {
    /// Options for creating a `Pod` (`ValidatePodCreate`): fully strict.
    pub const POD: Self = Self {
        resource_is_pod: true,
        allow_invalid_label_value_in_required_node_affinity: false,
        allow_indivisible_hugepages: false,
        allow_invalid_pod_deletion_cost: false,
        allow_invalid_topology_spread_constraint_label_selector: false,
        old_pod_violates_match_label_keys_validation: false,
        allow_user_namespaces_host_network_support: false,
        allow_user_namespaces_with_volume_devices: false,
        allow_existing_restart_container_for_non_sidecar_init_container: false,
        allow_sys_admin_when_privilege_escalation_false: false,
        allow_init_container_limits_exceeding_pod_limits: false,
    };
    /// Options for an embedded `PodTemplateSpec` (Deployment, ReplicaSet,
    /// DaemonSet, StatefulSet, Job, PodTemplate, ...).
    pub const TEMPLATE: Self = Self {
        resource_is_pod: false,
        ..Self::POD
    };

    /// `GetValidationOptionsFromPodSpecAndMeta(new, old, ...)` for
    /// `ValidatePodUpdate`: [`Self::POD`], relaxed only for legacy values
    /// the *old* pod already persisted, so an existing pod carrying them
    /// can still take an image-only update, scheduling-gate removal or
    /// `/status` update while create stays strict.
    #[must_use]
    pub fn for_pod_update(old: &Pod) -> Self {
        Self::POD.relaxed_for(&old.spec, old.metadata.annotations.as_ref())
    }

    /// `GetValidationOptionsFromPodTemplate(new, old)` for workload template
    /// updates: [`Self::TEMPLATE`], relaxed only for legacy values the *old*
    /// template already persisted.
    #[must_use]
    pub fn for_pod_template_update(old: &PodTemplateSpec) -> Self {
        Self::TEMPLATE.relaxed_for(&old.spec, old.metadata.annotations.as_ref())
    }

    /// The `oldPodSpec != nil` / `oldPodMeta != nil` half of
    /// `GetValidationOptionsFromPodSpecAndMeta`.
    fn relaxed_for(self, old: &PodSpec, annotations: Option<&BTreeMap<String, String>>) -> Self {
        Self {
            resource_is_pod: self.resource_is_pod,
            allow_invalid_label_value_in_required_node_affinity:
                has_invalid_label_value_in_required_node_affinity(old),
            allow_indivisible_hugepages: uses_indivisible_huge_pages_values(old),
            allow_invalid_pod_deletion_cost: has_invalid_pod_deletion_cost(annotations),
            allow_invalid_topology_spread_constraint_label_selector:
                has_invalid_topology_spread_constraint_label_selector(old),
            old_pod_violates_match_label_keys_validation:
                has_invalid_topology_spread_constraint_match_label_keys(old),
            allow_user_namespaces_host_network_support: old.host_users == Some(false)
                && old.host_network,
            allow_user_namespaces_with_volume_devices: has_user_namespaces_with_volume_devices(old),
            allow_existing_restart_container_for_non_sidecar_init_container:
                has_restart_container_for_non_sidecar_init_container(old),
            allow_sys_admin_when_privilege_escalation_false:
                has_sys_admin_when_privilege_escalation_false(old),
            allow_init_container_limits_exceeding_pod_limits:
                has_init_container_limits_exceeding_pod_limits(old),
        }
    }
}

/// `hasInitContainerLimitsExceedingPodLimits`.
fn has_init_container_limits_exceeding_pod_limits(spec: &PodSpec) -> bool {
    let Some(pod) = spec.resources.as_deref().and_then(|r| r.limits.as_ref()) else {
        return false;
    };
    spec.init_containers
        .iter()
        .flat_map(|c| c.resources.limits.iter().flatten())
        .any(|(name, limit)| pod.get(name).is_some_and(|p| limit > p))
}

/// `useAllowSysAdminWhenPrivilegeEscalationFalse` (`pod_validation_options.go`).
fn has_sys_admin_when_privilege_escalation_false(spec: &PodSpec) -> bool {
    let check = |sc: Option<&SecurityContext>| {
        let Some(sc) = sc else { return false };
        if sc.allow_privilege_escalation == Some(true) {
            return false;
        }
        sc.capabilities
            .as_deref()
            .is_some_and(|c| c.add.iter().any(|a| a == "CAP_SYS_ADMIN"))
    };
    spec.init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
        .any(|c| check(c.security_context.as_deref()))
        || spec
            .ephemeral_containers
            .iter()
            .any(|c| check(c.ephemeral_container_common.security_context.as_deref()))
}

/// `hasInvalidTopologySpreadConstraintLabelSelector` (`pod_validation_options.go`).
fn has_invalid_topology_spread_constraint_label_selector(spec: &PodSpec) -> bool {
    let empty = FieldPath::new("");
    spec.topology_spread_constraints
        .iter()
        .any(|c| !validate_label_selector(c.label_selector.as_deref(), &empty).is_empty())
}

/// `hasInvalidTopologySpreadConstrainMatchLabelKeys` (`pod_validation_options.go`).
fn has_invalid_topology_spread_constraint_match_label_keys(spec: &PodSpec) -> bool {
    let empty = FieldPath::new("");
    spec.topology_spread_constraints.iter().any(|c| {
        !validate_match_label_keys(&c.match_label_keys, c.label_selector.as_deref(), &empty)
            .is_empty()
    })
}

/// `hasUserNamespacesWithVolumeDevices` (`pod_validation_options.go`).
fn has_user_namespaces_with_volume_devices(spec: &PodSpec) -> bool {
    if spec.host_users != Some(false) {
        return false;
    }
    spec.init_containers
        .iter()
        .any(|c| !c.volume_devices.is_empty())
        || spec
            .containers
            .iter()
            .flatten()
            .any(|c| !c.volume_devices.is_empty())
        || spec
            .ephemeral_containers
            .iter()
            .any(|c| !c.ephemeral_container_common.volume_devices.is_empty())
}

/// `hasRestartContainerForNonSidecarInitContainer` (`pod_validation_options.go`).
fn has_restart_container_for_non_sidecar_init_container(spec: &PodSpec) -> bool {
    spec.init_containers.iter().any(|c| {
        c.restart_policy.as_deref() != Some("Always")
            && c.resize_policy
                .iter()
                .any(|p| p.restart_policy == "RestartContainer")
    })
}

/// `helper.GetDeletionCostFromPodAnnotations`
/// (`pkg/apis/core/helper/helpers.go:529`): strict base-10 32-bit signed
/// integer check matching upstream `validFirstDigit` +
/// `strconv.ParseInt(value, 10, 32)`. Rejects leading `'+'` (e.g. `"+10"`)
/// and leading zeros (e.g. `"008"`).
pub(super) fn is_valid_pod_deletion_cost(v: &str) -> bool {
    let valid_first_digit = matches!(v.as_bytes().first(), Some(b'-' | b'1'..=b'9')) || v == "0";
    valid_first_digit && v.parse::<i32>().is_ok()
}

/// `oldPodMeta` compatibility check in
/// `GetValidationOptionsFromPodSpecAndMeta` (`pod_validation_options.go`):
/// `true` when existing annotations already carry an invalid
/// `controller.kubernetes.io/pod-deletion-cost` value.
pub(super) fn has_invalid_pod_deletion_cost(
    annotations: Option<&BTreeMap<String, String>>,
) -> bool {
    annotations
        .and_then(|a| a.get(POD_DELETION_COST))
        .is_some_and(|v| !is_valid_pod_deletion_cost(v))
}

/// `hasInvalidLabelValueInRequiredNodeAffinity`
/// (`helper.HasInvalidLabelValueInNodeSelectorTerms`): some required
/// node-affinity match-expression value is not a valid label value.
fn has_invalid_label_value_in_required_node_affinity(spec: &PodSpec) -> bool {
    spec.affinity
        .as_deref()
        .and_then(|a| a.node_affinity.as_deref())
        .and_then(|n| {
            n.required_during_scheduling_ignored_during_execution
                .as_deref()
        })
        .and_then(|r| r.node_selector_terms.as_deref())
        .unwrap_or_default()
        .iter()
        .flat_map(|t| &t.match_expressions)
        .flat_map(|e| &e.values)
        .any(|v| !is_valid_label_value(v).is_empty())
}

/// `usesIndivisibleHugePagesValues`: some huge-page quantity in any
/// container (init, regular, ephemeral), `spec.overhead` or pod-level
/// `spec.resources` is not a multiple of its page size.
fn uses_indivisible_huge_pages_values(spec: &PodSpec) -> bool {
    let indivisible = |list: Option<&BTreeMap<String, Quantity>>| {
        list.into_iter()
            .flatten()
            .any(|(n, q)| is_huge_page(n) && !is_huge_page_value_divisible(n, q))
    };
    let in_reqs = |r: &ResourceRequirements| {
        indivisible(r.limits.as_ref()) || indivisible(r.requests.as_ref())
    };
    spec.init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
        .any(|c| in_reqs(&c.resources))
        || spec
            .ephemeral_containers
            .iter()
            .any(|c| in_reqs(&c.ephemeral_container_common.resources))
        || indivisible(spec.overhead.as_ref())
        || spec.resources.as_deref().is_some_and(in_reqs)
}
