//! `ValidatePodCreate` / `ValidatePodUpdate` / `ValidatePodSpec` /
//! `ValidatePodTemplateSpec` and the container, probe, volume and resource
//! validators they call.

use std::collections::{BTreeMap, BTreeSet};

use rk_api_meta::Quantity;
use rk_api_meta::generated::meta_v1::LabelSelector;
use rk_api_meta::validation::{
    BadValue, DNS1123_LABEL_MAX_LENGTH, DNS1123_SUBDOMAIN_MAX_LENGTH, ErrorList, FieldError,
    FieldPath, inclusive_range_error, invalid_each, is_config_map_key, is_dns1123_label,
    is_dns1123_subdomain, is_env_var_name, is_qualified_name, is_valid_ip, is_valid_label_value,
    is_valid_port_name, is_valid_port_num, json_quote, json_string_list, json_string_map,
    name_is_dns_subdomain, validate_annotations, validate_dns1123_label, validate_label_name,
    validate_label_selector, validate_labels, validate_nonnegative_field, validate_object_meta,
    validate_object_meta_update, validate_positive_field, validate_qualified_name,
};

use super::misc::validate_tolerations;
use super::{FILE_MODE_ERROR_MSG, validate_port_num_or_name, validate_protocol};
use crate::core_v1::{
    Affinity, AppArmorProfile, ClusterTrustBundleProjection, ConfigMapKeySelector, Container,
    ContainerPort, ContainerResizePolicy, ContainerRestartRule, DownwardAPIVolumeFile,
    EnvFromSource, EnvVar, EphemeralContainer, EphemeralContainerCommon, FileKeySelector,
    HostAlias, KeyToPath, NodeAffinity, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
    ObjectFieldSelector, Pod, PodCertificateProjection, PodDNSConfig, PodOS, PodSecurityContext,
    PodSpec, PodTemplate, PodTemplateSpec, PreferredSchedulingTerm, Probe, ProbeHandler,
    ProjectedVolumeSource, ResourceClaim, ResourceFieldSelector, ResourceRequirements,
    SeccompProfile, SecretKeySelector, SecurityContext, ServiceAccountTokenProjection, Toleration,
    TopologySpreadConstraint, Volume, VolumeDevice, VolumeMount, VolumeSource,
    WindowsSecurityContextOptions,
};
use crate::semantic_eq;

/// `math.MaxInt32`.
const MAX_INT32: i64 = 2_147_483_647;

/// `core.MirrorPodAnnotationKey`.
pub const MIRROR_POD_ANNOTATION_KEY: &str = "kubernetes.io/config.mirror";
/// `v1.DeprecatedAppArmorBetaContainerAnnotationKeyPrefix`.
pub const APPARMOR_BETA_CONTAINER_ANNOTATION_PREFIX: &str =
    "container.apparmor.security.beta.kubernetes.io/";
/// `core.PodDeletionCost`.
pub const POD_DELETION_COST: &str = "controller.kubernetes.io/pod-deletion-cost";

/// The subset of upstream `PodValidationOptions` whose answer differs
/// between a Pod and a pod template; everything else follows the v1.37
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
    /// invalid deletion-cost annotation (`pkg/api/pod/util.go:498`, see
    /// [`Self::for_pod_update`]).
    pub allow_invalid_pod_deletion_cost: bool,
    /// `opts.AllowInvalidTopologySpreadConstraintLabelSelector`: skip the
    /// `labelSelector` check on `topologySpreadConstraints`. Only ever `true`
    /// on update when the *old* pod already persisted an invalid selector
    /// (`pkg/api/pod/util.go:459`).
    pub allow_invalid_topology_spread_constraint_label_selector: bool,
    /// `opts.OldPodViolatesMatchLabelKeysValidation`: switch
    /// `topologySpreadConstraints[*].matchLabelKeys` validation from preferred
    /// (`ValidateMatchLabelKeysAndMismatchLabelKeys`) to legacy
    /// (`ValidateMatchLabelKeysInTopologySpread`) on update when the *old*
    /// pod/template failed preferred validation (`pkg/api/pod/util.go:460-464`,
    /// `pkg/apis/core/validation/validation.go:9204-9210`).
    pub old_pod_violates_match_label_keys_validation: bool,
    /// `opts.AllowUserNamespacesHostNetworkSupport`: permit `hostNetwork: true`
    /// with `hostUsers: false`. Default `false` in v1.37 (`UserNamespacesHostNetworkSupport`
    /// is alpha/off); `true` on update only when the *old* pod already used both
    /// (`pkg/api/pod/util.go:447`).
    pub allow_user_namespaces_host_network_support: bool,
    /// `opts.AllowUserNamespacesWithVolumeDevices`: permit `volumeDevices`
    /// with `hostUsers: false` on update when the *old* pod/template already
    /// persisted both (`pkg/api/pod/util.go:491`,
    /// `pkg/apis/core/validation/validation.go:4066`).
    pub allow_user_namespaces_with_volume_devices: bool,
    /// `opts.AllowExistingRestartContainerForNonSidecarInitContainer`: permit
    /// `resizePolicy[*].restartPolicy: RestartContainer` on non-sidecar init
    /// containers on update when the *old* pod already persisted it
    /// (`pkg/api/pod/util.go:439`).
    pub allow_existing_restart_container_for_non_sidecar_init_container: bool,
    /// `opts.AllowSysAdminWhenPrivilegeEscalationFalse`: permit
    /// `allowPrivilegeEscalation: false` together with `CAP_SYS_ADMIN` on
    /// update when the *old* pod/template already persisted it
    /// (`pkg/api/pod/util.go:496`, `validation.go:8832`).
    pub allow_sys_admin_when_privilege_escalation_false: bool,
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
    };
    /// Options for an embedded `PodTemplateSpec` (Deployment, ReplicaSet,
    /// DaemonSet, StatefulSet, Job, PodTemplate, ...).
    pub const TEMPLATE: Self = Self {
        resource_is_pod: false,
        allow_invalid_label_value_in_required_node_affinity: false,
        allow_indivisible_hugepages: false,
        allow_invalid_pod_deletion_cost: false,
        allow_invalid_topology_spread_constraint_label_selector: false,
        old_pod_violates_match_label_keys_validation: false,
        allow_user_namespaces_host_network_support: false,
        allow_user_namespaces_with_volume_devices: false,
        allow_existing_restart_container_for_non_sidecar_init_container: false,
        allow_sys_admin_when_privilege_escalation_false: false,
    };

    /// `GetValidationOptionsFromPodSpecAndMeta(new, old, ...)` for
    /// `ValidatePodUpdate`: [`Self::POD`], relaxed only for legacy values
    /// the *old* pod already persisted, so an existing pod carrying them
    /// can still take an image-only update, scheduling-gate removal or
    /// `/status` update while create stays strict.
    #[must_use]
    pub fn for_pod_update(old: &Pod) -> Self {
        Self {
            allow_invalid_label_value_in_required_node_affinity:
                has_invalid_label_value_in_required_node_affinity(&old.spec),
            allow_indivisible_hugepages: uses_indivisible_huge_pages_values(&old.spec),
            allow_invalid_pod_deletion_cost: has_invalid_pod_deletion_cost(
                old.metadata.annotations.as_ref(),
            ),
            allow_invalid_topology_spread_constraint_label_selector:
                has_invalid_topology_spread_constraint_label_selector(&old.spec),
            old_pod_violates_match_label_keys_validation:
                has_invalid_topology_spread_constraint_match_label_keys(&old.spec),
            allow_user_namespaces_host_network_support: old.spec.host_users == Some(false)
                && old.spec.host_network,
            allow_user_namespaces_with_volume_devices: has_user_namespaces_with_volume_devices(
                &old.spec,
            ),
            allow_existing_restart_container_for_non_sidecar_init_container:
                has_restart_container_for_non_sidecar_init_container(&old.spec),
            allow_sys_admin_when_privilege_escalation_false:
                has_sys_admin_when_privilege_escalation_false(&old.spec),
            ..Self::POD
        }
    }

    /// `GetValidationOptionsFromPodTemplate(new, old)` (`pkg/api/pod/util.go:667`)
    /// for workload template updates: [`Self::TEMPLATE`], relaxed only for
    /// legacy values the *old* template already persisted (invalid required
    /// node-affinity label values, indivisible hugepages quantities, or an
    /// invalid `controller.kubernetes.io/pod-deletion-cost` annotation).
    #[must_use]
    pub fn for_pod_template_update(old: &PodTemplateSpec) -> Self {
        Self {
            allow_invalid_label_value_in_required_node_affinity:
                has_invalid_label_value_in_required_node_affinity(&old.spec),
            allow_indivisible_hugepages: uses_indivisible_huge_pages_values(&old.spec),
            allow_invalid_pod_deletion_cost: has_invalid_pod_deletion_cost(
                old.metadata.annotations.as_ref(),
            ),
            allow_invalid_topology_spread_constraint_label_selector:
                has_invalid_topology_spread_constraint_label_selector(&old.spec),
            old_pod_violates_match_label_keys_validation:
                has_invalid_topology_spread_constraint_match_label_keys(&old.spec),
            allow_user_namespaces_host_network_support: old.spec.host_users == Some(false)
                && old.spec.host_network,
            allow_user_namespaces_with_volume_devices: has_user_namespaces_with_volume_devices(
                &old.spec,
            ),
            allow_existing_restart_container_for_non_sidecar_init_container:
                has_restart_container_for_non_sidecar_init_container(&old.spec),
            allow_sys_admin_when_privilege_escalation_false:
                has_sys_admin_when_privilege_escalation_false(&old.spec),
            ..Self::TEMPLATE
        }
    }
}

/// `useAllowSysAdminWhenPrivilegeEscalationFalse` (`pkg/api/pod/util.go:575-605`).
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

/// `hasInvalidTopologySpreadConstraintLabelSelector` (`pkg/api/pod/util.go:459`).
fn has_invalid_topology_spread_constraint_label_selector(spec: &PodSpec) -> bool {
    let empty = FieldPath::new("");
    spec.topology_spread_constraints
        .iter()
        .any(|c| !validate_label_selector(c.label_selector.as_deref(), &empty).is_empty())
}

/// `hasInvalidTopologySpreadConstrainMatchLabelKeys` (`pkg/api/pod/util.go:375`).
fn has_invalid_topology_spread_constraint_match_label_keys(spec: &PodSpec) -> bool {
    let empty = FieldPath::new("");
    spec.topology_spread_constraints.iter().any(|c| {
        !validate_match_label_keys(&c.match_label_keys, c.label_selector.as_deref(), &empty)
            .is_empty()
    })
}

/// `hasUserNamespacesWithVolumeDevices` (`pkg/api/pod/util.go:1944`).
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

/// `hasRestartContainerForNonSidecarInitContainer` (`pkg/api/pod/util.go:439`).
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
fn is_valid_pod_deletion_cost(v: &str) -> bool {
    let valid_first_digit = matches!(v.as_bytes().first(), Some(b'-' | b'1'..=b'9')) || v == "0";
    valid_first_digit && v.parse::<i32>().is_ok()
}

/// `oldPodMeta` compatibility check in
/// `GetValidationOptionsFromPodSpecAndMeta` (`pkg/api/pod/util.go:498`):
/// `true` when existing annotations already carry an invalid
/// `controller.kubernetes.io/pod-deletion-cost` value.
fn has_invalid_pod_deletion_cost(annotations: Option<&BTreeMap<String, String>>) -> bool {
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

/// The volumes that validated cleanly (`vols` upstream), keyed by name:
/// mounts may only reference these. The value is `isMatchedDevice`'s
/// `isPVC` (a `persistentVolumeClaim` or `ephemeral` source, the only ones
/// `volumeDevices` may use).
pub type ValidVolumes = BTreeMap<String, bool>;

// ---------------------------------------------------------------------------
// Probes.
// ---------------------------------------------------------------------------

fn validate_handler(h: &ProbeHandler, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut n = 0;
    let mut take = |name: &str, errs: &mut ErrorList| -> bool {
        if n > 0 {
            errs.push(FieldError::forbidden(
                &path.child(name),
                "may not specify more than 1 handler type",
            ));
            false
        } else {
            n += 1;
            true
        }
    };
    if let Some(e) = h.exec.as_deref() {
        if take("exec", &mut errs) && e.command.is_empty() {
            errs.push(FieldError::required(
                &path.child("exec").child("command"),
                "",
            ));
        }
    }
    if let Some(g) = h.http_get.as_deref() {
        if take("httpGet", &mut errs) {
            let p = path.child("httpGet");
            if g.path.is_empty() {
                errs.push(FieldError::required(&p.child("path"), ""));
            }
            errs.append(validate_port_num_or_name(&g.port, &p.child("port")));
            if !matches!(g.scheme.as_str(), "HTTP" | "HTTPS") {
                errs.push(FieldError::not_supported(
                    &p.child("scheme"),
                    &g.scheme,
                    &["HTTP", "HTTPS"],
                ));
            }
        }
    }
    if let Some(t) = h.tcp_socket.as_deref() {
        if take("tcpSocket", &mut errs) {
            errs.append(validate_port_num_or_name(
                &t.port,
                &path.child("tcpSocket").child("port"),
            ));
        }
    }
    if let Some(g) = h.grpc.as_deref() {
        if take("grpc", &mut errs) {
            let v = i64::from(g.port);
            errs.append(invalid_each(
                &path.child("grpc").child("port"),
                v,
                is_valid_port_num(v),
            ));
        }
    }
    if n == 0 {
        errs.push(FieldError::required(path, "must specify a handler type"));
    }
    errs
}

/// `validateProbe` (handler, non-negative timings, positive grace period).
#[must_use]
pub fn validate_probe(p: &Probe, path: &FieldPath) -> ErrorList {
    let mut errs = validate_handler(&p.probe_handler, path);
    for (name, v) in [
        ("initialDelaySeconds", p.initial_delay_seconds),
        ("timeoutSeconds", p.timeout_seconds),
        ("periodSeconds", p.period_seconds),
        ("successThreshold", p.success_threshold),
        ("failureThreshold", p.failure_threshold),
    ] {
        errs.append(validate_nonnegative_field(i64::from(v), &path.child(name)));
    }
    if let Some(g) = p.termination_grace_period_seconds {
        if g <= 0 {
            errs.push(FieldError::invalid(
                &path.child("terminationGracePeriodSeconds"),
                g,
                "must be greater than 0",
            ));
        }
    }
    errs
}

/// `validateLivenessProbe` / `validateReadinessProbe` / `validateStartupProbe`.
fn validate_container_probes(c: &Container, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    for (name, probe) in [
        ("livenessProbe", &c.liveness_probe),
        ("startupProbe", &c.startup_probe),
    ] {
        if let Some(p) = probe.as_deref() {
            let pp = path.child(name);
            errs.append(validate_probe(p, &pp));
            if p.success_threshold != 1 {
                errs.push(FieldError::invalid(
                    &pp.child("successThreshold"),
                    p.success_threshold,
                    "must be 1",
                ));
            }
        }
    }
    if let Some(p) = c.readiness_probe.as_deref() {
        let pp = path.child("readinessProbe");
        errs.append(validate_probe(p, &pp));
        if let Some(g) = p.termination_grace_period_seconds {
            errs.push(FieldError::invalid(
                &pp.child("terminationGracePeriodSeconds"),
                g,
                "must not be set for readinessProbes",
            ));
        }
    }
    errs
}

// ---------------------------------------------------------------------------
// Container fields.
// ---------------------------------------------------------------------------

/// `validateContainerPorts`.
#[must_use]
pub fn validate_container_ports(ports: &[ContainerPort], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut names = BTreeSet::new();
    for (i, p) in ports.iter().enumerate() {
        let ip = path.index(i);
        if !p.name.is_empty() {
            let msgs = is_valid_port_name(&p.name);
            if !msgs.is_empty() {
                errs.append(invalid_each(&ip.child("name"), &p.name, msgs));
            } else if !names.insert(p.name.as_str()) {
                errs.push(FieldError::duplicate(&ip.child("name"), &p.name));
            }
        }
        if p.container_port == 0 {
            errs.push(FieldError::required(&ip.child("containerPort"), ""));
        } else {
            let v = i64::from(p.container_port);
            errs.append(invalid_each(
                &ip.child("containerPort"),
                v,
                is_valid_port_num(v),
            ));
        }
        if p.host_port != 0 {
            let v = i64::from(p.host_port);
            errs.append(invalid_each(&ip.child("hostPort"), v, is_valid_port_num(v)));
        }
        errs.append(validate_protocol(&p.protocol, &ip.child("protocol")));
    }
    errs
}

/// `validEnvDownwardAPIFieldPathExpressions` (`pkg/apis/core/validation/validation.go:2855`),
/// sorted as `sets.List` returns them for the `NotSupported` list.
const ENV_DOWNWARD_API_FIELD_PATHS: [&str; 9] = [
    "metadata.name",
    "metadata.namespace",
    "metadata.uid",
    "spec.nodeName",
    "spec.serviceAccountName",
    "status.hostIP",
    "status.hostIPs",
    "status.podIP",
    "status.podIPs",
];

/// `validVolumeDownwardAPIFieldPathExpressions` (`pkg/apis/core/validation/validation.go:1119`),
/// sorted as `sets.List` returns them for the `NotSupported` list.
const VOLUME_DOWNWARD_API_FIELD_PATHS: [&str; 5] = [
    "metadata.annotations",
    "metadata.labels",
    "metadata.name",
    "metadata.namespace",
    "metadata.uid",
];

/// `fieldpath.SplitMaybeSubscriptedPath` (`pkg/fieldpath/fieldpath.go:107`).
fn split_maybe_subscripted_path(field_path: &str) -> (&str, &str, bool) {
    let Some(s) = field_path.strip_suffix("']") else {
        return (field_path, "", false);
    };
    let Some((path, subscript)) = s.split_once("['") else {
        return (field_path, "", false);
    };
    if path.is_empty() {
        return (field_path, "", false);
    }
    (path, subscript, true)
}

/// `podshelper.ConvertDownwardAPIFieldLabel` (`pkg/apis/core/pods/helpers.go:61`).
fn convert_downward_api_field_label<'a>(version: &str, label: &'a str) -> Result<&'a str, String> {
    if version != "v1" {
        return Err(format!("unsupported pod version: {version}"));
    }
    let (path, _, is_subscripted) = split_maybe_subscripted_path(label);
    if is_subscripted {
        return match path {
            "metadata.annotations" | "metadata.labels" => Ok(label),
            _ => Err(format!("field label does not support subscript: {label}")),
        };
    }
    match label {
        "metadata.annotations"
        | "metadata.labels"
        | "metadata.name"
        | "metadata.namespace"
        | "metadata.uid"
        | "spec.nodeName"
        | "spec.restartPolicy"
        | "spec.serviceAccountName"
        | "spec.schedulerName"
        | "status.phase"
        | "status.hostIP"
        | "status.hostIPs"
        | "status.podIP"
        | "status.podIPs" => Ok(label),
        // Backwards compatibility with old v1 clients sending `spec.host`.
        "spec.host" => Ok("spec.nodeName"),
        _ => Err(format!("field label not supported: {label}")),
    }
}

/// Go `strings.ToLower` (`unicode.ToLower` per rune, simple 1:1 Unicode
/// lowercase mapping, `pkg/apis/core/validation/validation.go:2951`).
/// Rust's `str::to_lowercase` uses full SpecialCasing (expanding `U+0130` `'İ'`
/// to `"i\u{0307}"` rather than `'i'`), which disagrees with Go on annotation
/// subscript validation.
fn go_to_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\u{0130}' {
            out.push('i');
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// `validateObjectFieldSelector` (`pkg/apis/core/validation/validation.go:2930`).
fn validate_object_field_selector(
    fs: &ObjectFieldSelector,
    expressions: &[&str],
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if fs.api_version.is_empty() {
        errs.push(FieldError::required(&path.child("apiVersion"), ""));
        return errs;
    }
    if fs.field_path.is_empty() {
        errs.push(FieldError::required(&path.child("fieldPath"), ""));
        return errs;
    }
    let internal = match convert_downward_api_field_label(&fs.api_version, &fs.field_path) {
        Ok(p) => p,
        Err(err) => {
            errs.push(FieldError::invalid(
                &path.child("fieldPath"),
                &fs.field_path,
                format!("error converting fieldPath: {err}"),
            ));
            return errs;
        }
    };
    let (base, subscript, is_subscripted) = split_maybe_subscripted_path(internal);
    if is_subscripted {
        match base {
            "metadata.annotations" => {
                errs.append(validate_qualified_name(&go_to_lower(subscript), path));
            }
            "metadata.labels" => {
                errs.append(validate_qualified_name(subscript, path));
            }
            _ => {
                errs.push(FieldError::invalid(
                    path,
                    base,
                    "does not support subscript",
                ));
            }
        }
    } else if !expressions.contains(&base) {
        errs.push(FieldError::not_supported(
            &path.child("fieldPath"),
            base,
            expressions,
        ));
    }
    errs
}

/// `validateConfigMapKeySelector` (`pkg/apis/core/validation/validation.go:3091`).
fn validate_config_map_key_selector(s: &ConfigMapKeySelector, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let name = &s.local_object_reference.name;
    errs.append(invalid_each(
        &path.child("name"),
        name,
        name_is_dns_subdomain(name, false),
    ));
    if s.key.is_empty() {
        errs.push(FieldError::required(&path.child("key"), ""));
    } else {
        errs.append(invalid_each(
            &path.child("key"),
            &s.key,
            is_config_map_key(&s.key),
        ));
    }
    errs
}

/// `validateSecretKeySelector` (`pkg/apis/core/validation/validation.go:3109`).
fn validate_secret_key_selector(s: &SecretKeySelector, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let name = &s.local_object_reference.name;
    errs.append(invalid_each(
        &path.child("name"),
        name,
        name_is_dns_subdomain(name, false),
    ));
    if s.key.is_empty() {
        errs.push(FieldError::required(&path.child("key"), ""));
    } else {
        errs.append(invalid_each(
            &path.child("key"),
            &s.key,
            is_config_map_key(&s.key),
        ));
    }
    errs
}

/// `validateFileKeySelector` (`pkg/apis/core/validation/validation.go:3127`).
fn validate_file_key_selector(s: &FileKeySelector, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if s.key.is_empty() {
        errs.push(FieldError::required(&path.child("key"), ""));
    } else {
        errs.append(invalid_each(
            &path.child("key"),
            &s.key,
            is_env_var_name(&s.key),
        ));
    }
    if s.volume_name.is_empty() {
        errs.push(FieldError::required(&path.child("volumeName"), ""));
    } else {
        errs.append(validate_dns1123_label(
            &s.volume_name,
            &path.child("volumeName"),
        ));
    }
    if s.path.is_empty() {
        errs.push(FieldError::required(&path.child("path"), ""));
    } else if s.path.split('/').any(|seg| seg == "..") {
        errs.push(FieldError::invalid(
            &path.child("path"),
            &s.path,
            "must not contain '..'",
        ));
    }
    errs
}

/// `validateEnvVarValueFrom` (`pkg/apis/core/validation/validation.go:2881`).
fn validate_env_value_from(e: &EnvVar, path: &FieldPath) -> ErrorList {
    let Some(src) = e.value_from.as_deref() else {
        return ErrorList::new();
    };
    let mut errs = ErrorList::new();
    let mut n = 0usize;
    if let Some(fr) = src.field_ref.as_deref() {
        n += 1;
        errs.append(validate_object_field_selector(
            fr,
            &ENV_DOWNWARD_API_FIELD_PATHS,
            &path.child("fieldRef"),
        ));
    }
    if let Some(rf) = src.resource_field_ref.as_deref() {
        n += 1;
        errs.append(validate_container_resource_field_selector(
            rf,
            &path.child("resourceFieldRef"),
            false,
        ));
    }
    if let Some(cm) = src.config_map_key_ref.as_deref() {
        n += 1;
        errs.append(validate_config_map_key_selector(
            cm,
            &path.child("configMapKeyRef"),
        ));
    }
    if let Some(sec) = src.secret_key_ref.as_deref() {
        n += 1;
        errs.append(validate_secret_key_selector(
            sec,
            &path.child("secretKeyRef"),
        ));
    }
    if let Some(fkr) = src.file_key_ref.as_deref() {
        n += 1;
        errs.append(validate_file_key_selector(fkr, &path.child("fileKeyRef")));
    }
    // `EnvFiles` is beta/on in v1.37.3 (`AllowEnvFilesValidation: true`).
    match n {
        0 => errs.push(FieldError::invalid(
            path,
            "",
            "must specify one of: `fieldRef`, `resourceFieldRef`, `configMapKeyRef`, `secretKeyRef` or `fileKeyRef`",
        )),
        _ if !e.value.is_empty() => errs.push(FieldError::invalid(
            path,
            "",
            "may not be specified when `value` is not empty",
        )),
        1 => {}
        _ => errs.push(FieldError::invalid(
            path,
            "",
            "may not have more than one field specified at a time",
        )),
    }
    errs
}

/// `ValidateEnv` (relaxed environment-variable names).
#[must_use]
pub fn validate_env(env: &[EnvVar], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, e) in env.iter().enumerate() {
        let ip = path.index(i);
        if e.name.is_empty() {
            errs.push(FieldError::required(&ip.child("name"), ""));
        } else {
            errs.append(invalid_each(
                &ip.child("name"),
                &e.name,
                is_env_var_name(&e.name),
            ));
        }
        errs.append(validate_env_value_from(e, &ip.child("valueFrom")));
    }
    errs
}

/// `ValidateEnvFrom`: relaxed env-var `prefix`, exactly one of
/// `configMapRef` / `secretRef`, each naming a DNS subdomain.
#[must_use]
pub fn validate_env_from(env_from: &[EnvFromSource], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, e) in env_from.iter().enumerate() {
        let ip = path.index(i);
        if !e.prefix.is_empty() {
            errs.append(invalid_each(
                &ip.child("prefix"),
                &e.prefix,
                is_env_var_name(&e.prefix),
            ));
        }
        let mut n = 0;
        let refs = [
            (
                "configMapRef",
                e.config_map_ref
                    .as_deref()
                    .map(|r| &r.local_object_reference.name),
            ),
            (
                "secretRef",
                e.secret_ref
                    .as_deref()
                    .map(|r| &r.local_object_reference.name),
            ),
        ];
        for (field, name) in refs {
            let Some(name) = name else {
                continue;
            };
            n += 1;
            let np = ip.child(field).child("name");
            if name.is_empty() {
                errs.push(FieldError::required(&np, ""));
            } else {
                errs.append(invalid_each(&np, name, name_is_dns_subdomain(name, true)));
            }
        }
        match n {
            0 => errs.push(FieldError::invalid(
                path,
                "",
                "must specify one of: `configMapRef` or `secretRef`",
            )),
            1 => {}
            _ => errs.push(FieldError::invalid(
                path,
                "",
                "may not have more than one field specified at a time",
            )),
        }
    }
    errs
}

/// `validateLocalDescendingPath`: relative, without `..` elements.
fn validate_local_descending_path(p: &str, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if p.starts_with('/') {
        errs.push(FieldError::invalid(path, p, "must be a relative path"));
    }
    if p.split('/').any(|seg| seg == "..") {
        errs.push(FieldError::invalid(path, p, "must not contain '..'"));
    }
    errs
}

/// `ValidateLocalNonReservedPath`.
fn validate_local_non_reserved_path(p: &str, path: &FieldPath) -> ErrorList {
    let mut errs = validate_local_descending_path(p, path);
    if p.starts_with("..") && !p.starts_with("../") {
        errs.push(FieldError::invalid(path, p, "must not start with '..'"));
    }
    errs
}

/// `supportedMountPropagations` (sorted, `pkg/apis/core/validation/validation.go:1456`).
const SUPPORTED_MOUNT_PROPAGATIONS: [&str; 3] = ["Bidirectional", "HostToContainer", "None"];

/// `validateMountPropagation` (`pkg/apis/core/validation/validation.go:1449`).
fn validate_mount_propagation(mp: &str, container: &Container, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if !SUPPORTED_MOUNT_PROPAGATIONS.contains(&mp) {
        errs.push(FieldError::not_supported(
            path,
            mp,
            &SUPPORTED_MOUNT_PROPAGATIONS,
        ));
    }
    let privileged = container
        .security_context
        .as_deref()
        .and_then(|sc| sc.privileged)
        .unwrap_or(false);
    if mp == "Bidirectional" && !privileged {
        errs.push(FieldError::forbidden(
            path,
            "Bidirectional mount propagation is available only to privileged containers",
        ));
    }
    errs
}

/// `supportedRRO` (sorted, `pkg/apis/core/validation/validation.go:1496`).
const SUPPORTED_RECURSIVE_READ_ONLY: [&str; 3] = ["Disabled", "Enabled", "IfPossible"];

/// `validateMountRecursiveReadOnly` (`pkg/apis/core/validation/validation.go:1480`).
/// `RecursiveReadOnlyMounts` is GA/locked-on in v1.37.3.
fn validate_mount_recursive_read_only(m: &VolumeMount, path: &FieldPath) -> ErrorList {
    let Some(rro) = m.recursive_read_only.as_deref() else {
        return ErrorList::new();
    };
    let mut errs = ErrorList::new();
    match rro {
        "Disabled" => {}
        "Enabled" | "IfPossible" => {
            if !m.read_only {
                errs.push(FieldError::forbidden(
                    path,
                    "may only be specified when readOnly is true",
                ));
            }
            if m.mount_propagation.as_deref().is_some_and(|p| p != "None") {
                errs.push(FieldError::forbidden(
                    path,
                    "may only be specified when mountPropagation is None or not specified",
                ));
            }
        }
        other => {
            errs.push(FieldError::not_supported(
                path,
                other,
                &SUPPORTED_RECURSIVE_READ_ONLY,
            ));
        }
    }
    errs
}

/// `ValidateVolumeMounts` (`pkg/apis/core/validation/validation.go:3176`;
/// `subPath`, `subPathExpr`, `mountPropagation` and `recursiveReadOnly` errors
/// are reported on the unindexed list path, like upstream).
fn validate_volume_mounts(
    container: &Container,
    vols: &ValidVolumes,
    path: &FieldPath,
) -> ErrorList {
    let mounts = &container.volume_mounts;
    let devices = &container.volume_devices;
    let mut errs = ErrorList::new();
    let mut points = BTreeSet::new();
    for (i, m) in mounts.iter().enumerate() {
        let ip = path.index(i);
        if m.name.is_empty() {
            errs.push(FieldError::required(&ip.child("name"), ""));
        }
        if !vols.contains_key(&m.name) {
            errs.push(FieldError::not_found(&ip.child("name"), &m.name));
        }
        if m.mount_path.is_empty() {
            errs.push(FieldError::required(&ip.child("mountPath"), ""));
        }
        if !points.insert(m.mount_path.as_str()) {
            errs.push(FieldError::invalid(
                &ip.child("mountPath"),
                &m.mount_path,
                "must be unique",
            ));
        }
        if devices.iter().any(|d| d.name == m.name) {
            errs.push(FieldError::invalid(
                &ip.child("name"),
                &m.name,
                "must not already exist in volumeDevices",
            ));
        }
        if devices.iter().any(|d| d.device_path == m.mount_path) {
            errs.push(FieldError::invalid(
                &ip.child("mountPath"),
                &m.mount_path,
                "must not already exist as a path in volumeDevices",
            ));
        }
        if !m.sub_path.is_empty() {
            errs.append(validate_local_descending_path(
                &m.sub_path,
                &path.child("subPath"),
            ));
        }
        if !m.sub_path_expr.is_empty() {
            if !m.sub_path.is_empty() {
                errs.push(FieldError::invalid(
                    &ip.child("subPathExpr"),
                    &m.sub_path_expr,
                    "subPathExpr and subPath are mutually exclusive",
                ));
            }
            errs.append(validate_local_descending_path(
                &m.sub_path_expr,
                &path.child("subPathExpr"),
            ));
        }
        if let Some(mp) = m.mount_propagation.as_deref() {
            errs.append(validate_mount_propagation(
                mp,
                container,
                &path.child("mountPropagation"),
            ));
        }
        errs.append(validate_mount_recursive_read_only(
            m,
            &path.child("recursiveReadOnly"),
        ));
    }
    errs
}

/// `ValidateVolumeDevices`: each device names a block-capable
/// (`persistentVolumeClaim` / `ephemeral`) volume and a unique, non-empty
/// `devicePath` without `..`, and does not collide with a volume mount.
#[must_use]
pub fn validate_volume_devices(
    devices: &[VolumeDevice],
    mounts: &[VolumeMount],
    vols: &ValidVolumes,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut paths = BTreeSet::new();
    let mut names = BTreeSet::new();
    for (i, d) in devices.iter().enumerate() {
        let ip = path.index(i);
        let (np, dp) = (ip.child("name"), ip.child("devicePath"));
        if d.name.is_empty() {
            errs.push(FieldError::required(&np, ""));
        }
        if names.contains(d.name.as_str()) {
            errs.push(FieldError::invalid(&np, &d.name, "must be unique"));
        }
        match vols.get(&d.name) {
            Some(false) => errs.push(FieldError::invalid(
                &np,
                &d.name,
                "can only use volume source type of PersistentVolumeClaim or Ephemeral for block mode",
            )),
            Some(true) => {}
            None => errs.push(FieldError::not_found(&np, &d.name)),
        }
        if d.device_path.is_empty() {
            errs.push(FieldError::required(&dp, ""));
        }
        if paths.contains(d.device_path.as_str()) {
            errs.push(FieldError::invalid(&dp, &d.device_path, "must be unique"));
        }
        if !d.device_path.is_empty() && d.device_path.split('/').any(|seg| seg == "..") {
            errs.push(FieldError::invalid(
                &dp,
                &d.device_path,
                "can not contain backsteps ('..')",
            ));
        } else {
            paths.insert(d.device_path.as_str());
        }
        if mounts.iter().any(|m| m.name == d.name) {
            errs.push(FieldError::invalid(
                &np,
                &d.name,
                "must not already exist in volumeMounts",
            ));
        }
        if mounts.iter().any(|m| m.mount_path == d.device_path) {
            errs.push(FieldError::invalid(
                &dp,
                &d.device_path,
                "must not already exist as a path in volumeMounts",
            ));
        }
        if !d.name.is_empty() {
            names.insert(d.name.as_str());
        }
    }
    errs
}

/// `validatePullPolicy`.
fn validate_pull_policy(policy: &str, path: &FieldPath) -> ErrorList {
    match policy {
        "Always" | "IfNotPresent" | "Never" => ErrorList::new(),
        "" => FieldError::required(path, "").into(),
        _ => FieldError::not_supported(path, policy, &["Always", "IfNotPresent", "Never"]).into(),
    }
}

// ---------------------------------------------------------------------------
// Resources.
// ---------------------------------------------------------------------------

const STANDARD_CONTAINER_RESOURCES: [&str; 3] = ["cpu", "memory", "ephemeral-storage"];
const STANDARD_RESOURCES: [&str; 20] = [
    "cpu",
    "memory",
    "ephemeral-storage",
    "requests.cpu",
    "requests.memory",
    "requests.ephemeral-storage",
    "limits.cpu",
    "limits.memory",
    "limits.ephemeral-storage",
    "pods",
    "services",
    "replicationcontrollers",
    "resourcequotas",
    "secrets",
    "configmaps",
    "persistentvolumeclaims",
    "storage",
    "requests.storage",
    "services.nodeports",
    "services.loadbalancers",
];

pub(super) fn is_huge_page(name: &str) -> bool {
    name.starts_with("hugepages-")
}

/// `helper.IsNativeResource`.
pub(super) fn is_native_resource(name: &str) -> bool {
    !name.contains('/') || name.contains("kubernetes.io/")
}

/// `helper.IsExtendedResourceName`.
fn is_extended_resource(name: &str) -> bool {
    !is_native_resource(name)
        && !name.starts_with("requests.")
        && is_qualified_name(&format!("requests.{name}")).is_empty()
}

/// `validateResourceName`: a qualified name, and a standard resource unless
/// fully qualified.
pub(super) fn validate_resource_name(name: &str, path: &FieldPath) -> ErrorList {
    let mut errs = invalid_each(path, name, is_qualified_name(name));
    if !errs.is_empty() {
        return errs;
    }
    if !(name.contains('/')
        || STANDARD_RESOURCES.contains(&name)
        || is_huge_page(name)
        || name.starts_with("requests.hugepages-"))
    {
        errs.push(FieldError::invalid(
            path,
            name,
            "must be a standard resource type or fully qualified",
        ));
    }
    errs
}

/// `ValidateContainerResourceName`.
pub fn validate_container_resource_name(name: &str, path: &FieldPath) -> ErrorList {
    let mut errs = validate_resource_name(name, path);
    if !name.contains('/') {
        if !(STANDARD_CONTAINER_RESOURCES.contains(&name) || is_huge_page(name)) {
            errs.push(FieldError::invalid(
                path,
                name,
                "must be a standard resource for containers",
            ));
        }
    } else if !is_native_resource(name) && !is_extended_resource(name) {
        errs.push(FieldError::invalid(
            path,
            name,
            "doesn't follow extended resource name standard",
        ));
    }
    errs
}

/// `resourcehelper.SupportedPodLevelResources()` (sorted, as `sets.List`
/// prints it): `cpu`, `memory` and every `hugepages-<size>`.
const SUPPORTED_POD_LEVEL_RESOURCES: [&str; 3] = ["cpu", "hugepages-", "memory"];

/// `validatePodResourceName`.
fn validate_pod_resource_name(name: &str, path: &FieldPath) -> ErrorList {
    let errs = validate_resource_name(name, path);
    if !errs.is_empty() {
        return errs;
    }
    if matches!(name, "cpu" | "memory") || is_huge_page(name) {
        errs
    } else {
        FieldError::not_supported(path, name, &SUPPORTED_POD_LEVEL_RESOURCES).into()
    }
}

/// `ValidateResourceQuantityValue`: non-negative, integral for extended
/// resources.
fn validate_quantity_value(name: &str, q: &Quantity, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if *q < Quantity::default() {
        errs.push(FieldError::invalid(
            path,
            q.as_str(),
            "must be greater than or equal to 0",
        ));
    }
    if !is_native_resource(name) && q.as_milli_i64().is_some_and(|m| m % 1000 != 0) {
        errs.push(FieldError::invalid(path, q.as_str(), "must be an integer"));
    }
    errs
}

/// `helper.IsHugePageResourceValueDivisible`: the page size parsed from
/// `hugepages-<size>` is a positive whole number of bytes and `q.Value()`
/// is an exact multiple of it.
fn is_huge_page_value_divisible(name: &str, q: &Quantity) -> bool {
    let Some(page) = name
        .strip_prefix("hugepages-")
        .and_then(|s| Quantity::parse(s).ok())
    else {
        return false;
    };
    if page <= Quantity::default() || page.as_milli_i64().is_none_or(|m| m % 1000 != 0) {
        return false;
    }
    match (q.as_bytes_i64(), page.as_bytes_i64()) {
        (Some(v), Some(size)) if size > 0 => v % size == 0,
        _ => false,
    }
}

/// `validateResourceQuantityHugePageValue`: a `hugepages-<size>` quantity
/// must be an integer multiple of `<size>` (e.g. `hugepages-2Mi: 3Mi` is
/// rejected) unless `opts.AllowIndivisibleHugePagesValues` (set only on
/// update when the *old* pod already held an indivisible value).
fn validate_huge_page_value(
    name: &str,
    q: &Quantity,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    if opts.allow_indivisible_hugepages
        || !is_huge_page(name)
        || is_huge_page_value_divisible(name, q)
    {
        return ErrorList::new();
    }
    FieldError::invalid(
        path,
        q.as_str(),
        format!("{} is not positive integer multiple of {name}", q.as_str()),
    )
    .into()
}

/// `validateResourceClaimNames` (`pkg/apis/core/validation/validation.go:8332-8387`).
fn validate_resource_claim_names(
    claims: &[ResourceClaim],
    pod_claim_names: &BTreeSet<&str>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    for (i, claim) in claims.iter().enumerate() {
        let ip = path.index(i);
        let name = claim.name.as_str();
        if name.is_empty() {
            errs.push(FieldError::required(&ip, ""));
            continue;
        }
        if names.contains(name) {
            errs.push(FieldError::duplicate(&ip, name));
        } else {
            let key = if claim.request.is_empty() {
                for existing in &names {
                    if let Some((prefix, _)) = existing.split_once('/') {
                        if prefix == name {
                            errs.push(FieldError::duplicate(&ip, name));
                        }
                    }
                }
                name.to_owned()
            } else {
                errs.append(validate_dns1123_label(&claim.request, &ip.child("request")));
                format!("{name}/{}", claim.request)
            };
            if names.contains(&key) {
                errs.push(FieldError::duplicate(&ip, &key));
            }
            names.insert(key);
        }
        if !pod_claim_names.contains(name) {
            let mut err = FieldError::not_found(&ip, name);
            if pod_claim_names.is_empty() {
                "must be one of the names in pod.spec.resourceClaims which is empty"
                    .clone_into(&mut err.detail);
            } else {
                let list: Vec<&str> = pod_claim_names.iter().copied().collect();
                err.detail = format!(
                    "must be one of the names in pod.spec.resourceClaims: {}",
                    list.join(", ")
                );
            }
            errs.push(err);
        }
    }
    errs
}

/// `validateResourceRequirements` with the given resource-name validator.
fn validate_resource_requirements_with(
    r: &ResourceRequirements,
    name_fn: fn(&str, &FieldPath) -> ErrorList,
    pod_claim_names: Option<&BTreeSet<&str>>,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let lim_path = path.child("limits");
    let req_path = path.child("requests");
    let empty = BTreeMap::new();
    let limits = r.limits.as_ref().unwrap_or(&empty);
    let (mut cpu_or_memory, mut huge_pages) = (false, false);
    for (name, q) in limits {
        let p = lim_path.key(name);
        errs.append(name_fn(name, &p));
        errs.append(validate_quantity_value(name, q, &p));
        errs.append(validate_huge_page_value(name, q, opts, &p));
        huge_pages |= is_huge_page(name);
        cpu_or_memory |= matches!(name.as_str(), "cpu" | "memory");
    }
    for (name, q) in r.requests.iter().flatten() {
        let p = req_path.key(name);
        errs.append(name_fn(name, &p));
        errs.append(validate_quantity_value(name, q, &p));
        let overcommit = is_native_resource(name) && !is_huge_page(name);
        match limits.get(name) {
            Some(l) if q != l && !overcommit => errs.push(FieldError::invalid(
                &req_path,
                q.as_str(),
                format!("must be equal to {name} limit of {}", l.as_str()),
            )),
            Some(l) if q > l => errs.push(FieldError::invalid(
                &req_path,
                q.as_str(),
                format!(
                    "must be less than or equal to {name} limit of {}",
                    l.as_str()
                ),
            )),
            None if !overcommit => errs.push(FieldError::required(
                &lim_path,
                "Limit must be set for non overcommitable resources",
            )),
            _ => {}
        }
        errs.append(validate_huge_page_value(name, q, opts, &p));
        huge_pages |= is_huge_page(name);
        cpu_or_memory |= matches!(name.as_str(), "cpu" | "memory");
    }
    if huge_pages && !cpu_or_memory {
        errs.push(FieldError::forbidden(
            path,
            "HugePages require cpu or memory",
        ));
    }
    if let Some(pod_claims) = pod_claim_names {
        if let Some(claims) = r.claims.as_deref() {
            errs.append(validate_resource_claim_names(
                claims,
                pod_claims,
                &path.child("claims"),
            ));
        }
    }
    errs
}

/// `ValidateContainerResourceRequirements`: valid container resource names
/// and values, `requests <= limits` (by [`Quantity`] value), request ==
/// limit for non-overcommittable (extended / huge-page) resources, and huge
/// pages only alongside `cpu` or `memory`.
#[must_use]
pub fn validate_resource_requirements(r: &ResourceRequirements, path: &FieldPath) -> ErrorList {
    let empty = BTreeSet::new();
    validate_resource_requirements_with(
        r,
        validate_container_resource_name,
        Some(&empty),
        PodValidationOptions::POD,
        path,
    )
}

type ResourceList = BTreeMap<String, Quantity>;

/// `addResourceList`.
fn add_resource_list(into: &mut ResourceList, add: &ResourceList) {
    for (k, v) in add {
        match into.get_mut(k) {
            Some(cur) => {
                if let Some(sum) = cur.checked_add(v) {
                    *cur = sum;
                }
            }
            None => {
                into.insert(k.clone(), v.clone());
            }
        }
    }
}

/// `maxResourceList`.
fn max_resource_list(into: &mut ResourceList, other: &ResourceList) {
    for (k, v) in other {
        match into.get_mut(k) {
            Some(cur) if *v > *cur => *cur = v.clone(),
            Some(_) => {}
            None => {
                into.insert(k.clone(), v.clone());
            }
        }
    }
}

/// `resourcehelper.AggregateContainerRequests` / `AggregateContainerLimits`
/// (no overhead, no in-place-resize status): the sum over regular and
/// restartable (sidecar) init containers, maxed against every init
/// container's own value plus the sidecars started before it.
fn aggregate_containers(
    spec: &PodSpec,
    pick: fn(&ResourceRequirements) -> Option<&ResourceList>,
) -> ResourceList {
    let empty = ResourceList::new();
    let mut total = ResourceList::new();
    for c in spec.containers.iter().flatten() {
        add_resource_list(&mut total, pick(&c.resources).unwrap_or(&empty));
    }
    let mut sidecars = ResourceList::new();
    let mut inits = ResourceList::new();
    for c in &spec.init_containers {
        let own = pick(&c.resources).unwrap_or(&empty);
        if c.restart_policy.as_deref() == Some("Always") {
            add_resource_list(&mut total, own);
            add_resource_list(&mut sidecars, own);
            max_resource_list(&mut inits, &sidecars);
        } else {
            let mut tmp = own.clone();
            add_resource_list(&mut tmp, &sidecars);
            max_resource_list(&mut inits, &tmp);
        }
    }
    max_resource_list(&mut total, &inits);
    total
}

/// `validatePodResourceConsistency`.
fn validate_pod_resource_consistency(
    spec: &PodSpec,
    pod: &ResourceRequirements,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let empty = ResourceList::new();
    let (pod_reqs, pod_lims) = (
        pod.requests.as_ref().unwrap_or(&empty),
        pod.limits.as_ref().unwrap_or(&empty),
    );
    let req_path = path.child("requests");
    for (name, ctr) in aggregate_containers(spec, |r| r.requests.as_ref()) {
        if let Some(p) = pod_reqs.get(&name) {
            if ctr > *p {
                errs.push(FieldError::invalid(
                    &req_path.key(&name),
                    p.as_str(),
                    format!(
                        "must be greater than or equal to aggregate container requests of {}",
                        ctr.as_str()
                    ),
                ));
            }
        }
    }
    for (name, ctr) in aggregate_containers(spec, |r| r.limits.as_ref()) {
        if !is_huge_page(&name) {
            continue;
        }
        if let Some(p) = pod_lims.get(&name) {
            if ctr > *p {
                errs.push(FieldError::invalid(
                    &path.child("limits").key(&name),
                    p.as_str(),
                    format!(
                        "must be greater than or equal to aggregate container limits of {}",
                        ctr.as_str()
                    ),
                ));
            }
        }
    }
    for (i, c) in spec.containers.iter().flatten().enumerate() {
        for (name, lim) in c.resources.limits.iter().flatten() {
            if let Some(p) = pod_lims.get(name) {
                if lim > p {
                    errs.push(FieldError::invalid(
                        &path.child("containers").index(i).key(name).child("limits"),
                        lim.as_str(),
                        format!("must be less than or equal to pod limits of {}", p.as_str()),
                    ));
                }
            }
        }
    }
    errs
}

/// `validatePodResources` (`PodLevelResources` is on by default in
/// v1.37): pod-level `spec.resources` use only `cpu`, `memory` and
/// huge pages, satisfy the per-list rules of
/// [`validate_resource_requirements`], and are consistent with the
/// containers (aggregate requests, huge-page limits, per-container limits).
fn validate_pod_resources(
    spec: &PodSpec,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let Some(r) = spec.resources.as_deref() else {
        return ErrorList::new();
    };
    let rp = path.child("resources");
    if spec.os.as_deref().is_some_and(|os| os.name == "windows") {
        return FieldError::forbidden(&rp, "may not be set for a windows pod").into();
    }
    let mut errs = ErrorList::new();
    if r.claims.as_deref().is_some_and(|c| !c.is_empty()) {
        errs.push(FieldError::forbidden(
            &rp.child("claims"),
            "claims may not be set for Resources at pod-level",
        ));
    }
    errs.append(validate_resource_requirements_with(
        r,
        validate_pod_resource_name,
        None,
        opts,
        &rp,
    ));
    errs.append(validate_pod_resource_consistency(spec, r, &rp));
    errs
}

// ---------------------------------------------------------------------------
// Security contexts.
// ---------------------------------------------------------------------------

/// `IsValidUserID` / `IsValidGroupID` (`0..=MaxInt32`).
fn validate_id(id: Option<i64>, path: &FieldPath) -> ErrorList {
    match id {
        Some(v) if !(0..=MAX_INT32).contains(&v) => {
            FieldError::invalid(path, v, inclusive_range_error(0, MAX_INT32)).into()
        }
        _ => ErrorList::new(),
    }
}

/// `json.Marshal(*core.SeccompProfile)` (internal type: Go field names).
fn seccomp_profile_json(sp: &SeccompProfile) -> String {
    let lp = sp
        .localhost_profile
        .as_deref()
        .map_or_else(|| "null".to_owned(), json_quote);
    format!(
        "{{\"Type\":{},\"LocalhostProfile\":{lp}}}",
        json_quote(&sp.type_)
    )
}

/// `validateSeccompProfileField`.
fn validate_seccomp_profile(sp: Option<&SeccompProfile>, path: &FieldPath) -> ErrorList {
    const TYPES: [&str; 3] = ["Localhost", "RuntimeDefault", "Unconfined"];
    let mut errs = ErrorList::new();
    let Some(sp) = sp else {
        return errs;
    };
    let tp = path.child("type");
    match sp.type_.as_str() {
        "Localhost" | "RuntimeDefault" | "Unconfined" => {}
        "" => errs.push(FieldError::required(
            &tp,
            "type is required when seccompProfile is set",
        )),
        other => errs.push(FieldError::not_supported(&tp, other, &TYPES)),
    }
    let lp = path.child("localhostProfile");
    if sp.type_ == "Localhost" {
        match sp.localhost_profile.as_deref() {
            None => errs.push(FieldError::required(
                &lp,
                "must be set when seccomp type is Localhost",
            )),
            Some(p) => errs.append(validate_local_descending_path(p, &lp)),
        }
    } else if sp.localhost_profile.is_some() {
        errs.push(FieldError::invalid(
            &lp,
            BadValue::GoSyntax(seccomp_profile_json(sp)),
            "can only be set when seccomp type is Localhost",
        ));
    }
    errs
}

/// `ValidateAppArmorProfileField`.
fn validate_app_armor_profile(p: Option<&AppArmorProfile>, path: &FieldPath) -> ErrorList {
    const MAX_LOCALHOST_PROFILE_LENGTH: i64 = 4095;
    let mut errs = ErrorList::new();
    let Some(p) = p else {
        return errs;
    };
    let lp = path.child("localhostProfile");
    match p.type_.as_str() {
        "Localhost" => match p.localhost_profile.as_deref() {
            None => errs.push(FieldError::required(
                &lp,
                "must be set when AppArmor type is Localhost",
            )),
            Some(v) => {
                if v.trim() != v {
                    errs.push(FieldError::invalid(
                        &lp,
                        v,
                        "must not be padded with whitespace",
                    ));
                } else if v.is_empty() {
                    errs.push(FieldError::required(
                        &lp,
                        "must be set when AppArmor type is Localhost",
                    ));
                }
                if i64::try_from(v.len()).unwrap_or(i64::MAX) > MAX_LOCALHOST_PROFILE_LENGTH {
                    errs.push(FieldError::too_long(&lp, MAX_LOCALHOST_PROFILE_LENGTH));
                }
            }
        },
        "RuntimeDefault" | "Unconfined" => {
            if let Some(v) = p.localhost_profile.as_deref() {
                errs.push(FieldError::invalid(
                    &lp,
                    v,
                    "can only be set when AppArmor type is Localhost",
                ));
            }
        }
        "" => errs.push(FieldError::required(
            &path.child("type"),
            "type is required when appArmorProfile is set",
        )),
        other => errs.push(FieldError::not_supported(
            &path.child("type"),
            other,
            &["Localhost", "RuntimeDefault", "Unconfined"],
        )),
    }
    errs
}

/// `SysctlMaxLength`.
const SYSCTL_MAX_LENGTH: usize = 253;

/// `IsValidSysctlName`: at most 253 bytes matching
/// `([a-z0-9]([-_a-z0-9]*[a-z0-9])?[\./])*[a-z0-9]([-_a-z0-9]*[a-z0-9])?`.
#[must_use]
pub fn is_valid_sysctl_name(name: &str) -> bool {
    let seg_ok = |seg: &str| {
        let b = seg.as_bytes();
        let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        matches!((b.first(), b.last()), (Some(&f), Some(&l)) if edge(f) && edge(l))
            && b.iter().all(|&c| edge(c) || c == b'-' || c == b'_')
    };
    name.len() <= SYSCTL_MAX_LENGTH && name.split(['.', '/']).all(seg_ok)
}

/// `utilsysctl.NormalizeName`: a name whose first separator is `/`
/// (`net/ipv4/conf/eno2.100/rp_filter`) has `.` and `/` swapped.
fn normalize_sysctl_name(name: &str) -> String {
    match name.find(['.', '/']) {
        Some(i) if name.as_bytes().get(i) == Some(&b'/') => name
            .chars()
            .map(|c| match c {
                '/' => '.',
                '.' => '/',
                c => c,
            })
            .collect(),
        _ => name.to_owned(),
    }
}

/// `utilsysctl.GetNamespace`: the kernel namespace a sysctl is isolated
/// by (`net` / `ipc`), if any.
fn sysctl_namespace(name: &str) -> Option<&'static str> {
    const IPC: [&str; 8] = [
        "kernel.sem",
        "kernel.shmall",
        "kernel.shmmax",
        "kernel.shmmni",
        "kernel.msgmax",
        "kernel.msgmnb",
        "kernel.msgmni",
        "kernel.shm_rmid_forced",
    ];
    let n = normalize_sysctl_name(name);
    if IPC.contains(&n.as_str()) || n.starts_with("fs.mqueue.") {
        Some("ipc")
    } else if n.starts_with("net.") {
        Some("net")
    } else {
        None
    }
}

/// `validateSysctls`.
fn validate_sysctls(sc: &PodSecurityContext, spec: &PodSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut names = BTreeSet::new();
    for (i, s) in sc.sysctls.iter().enumerate() {
        let np = path.index(i).child("name");
        if s.name.is_empty() {
            errs.push(FieldError::required(&np, ""));
        } else if !is_valid_sysctl_name(&s.name) {
            errs.push(FieldError::invalid(
                &np,
                &s.name,
                format!(
                    "must have at most {SYSCTL_MAX_LENGTH} characters and match regex ^([a-z0-9]([-_a-z0-9]*[a-z0-9])?[\\./])*[a-z0-9]([-_a-z0-9]*[a-z0-9])?$"
                ),
            ));
        } else if names.contains(s.name.as_str()) {
            errs.push(FieldError::duplicate(&np, &s.name));
        }
        match sysctl_namespace(&s.name) {
            Some("net") if spec.host_network => errs.push(FieldError::invalid(
                &np,
                &s.name,
                "may not be specified when 'hostNetwork' is true",
            )),
            Some("ipc") if spec.host_ipc => errs.push(FieldError::invalid(
                &np,
                &s.name,
                "may not be specified when 'hostIPC' is true",
            )),
            _ => {}
        }
        names.insert(s.name.as_str());
    }
    errs
}

/// `validatePodSpecSecurityContext`: user / group ids in `0..=MaxInt32`,
/// sysctls, `fsGroupChangePolicy`, seccomp and AppArmor profiles,
/// `supplementalGroupsPolicy` and `seLinuxChangePolicy`.
///
/// Like upstream, `runAsNonRoot: true` with `runAsUser: 0` is **accepted**
/// here: the kubelet rejects it when starting the container.
fn validate_pod_security_context(spec: &PodSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(sc) = spec.security_context.as_deref() else {
        return errs;
    };
    errs.append(validate_id(sc.fs_group, &path.child("fsGroup")));
    errs.append(validate_id(sc.run_as_user, &path.child("runAsUser")));
    errs.append(validate_id(sc.run_as_group, &path.child("runAsGroup")));
    let gp = path.child("supplementalGroups");
    for (i, g) in sc.supplemental_groups.iter().flatten().enumerate() {
        errs.append(validate_id(Some(*g), &gp.index(i)));
    }
    if !sc.sysctls.is_empty() {
        errs.append(validate_sysctls(sc, spec, &path.child("sysctls")));
    }
    if let Some(p) = sc.fs_group_change_policy.as_deref() {
        if !matches!(p, "Always" | "OnRootMismatch") {
            errs.push(FieldError::not_supported(
                &path.child("fsGroupChangePolicy"),
                p,
                &["Always", "OnRootMismatch"],
            ));
        }
    }
    errs.append(validate_seccomp_profile(
        sc.seccomp_profile.as_deref(),
        &path.child("seccompProfile"),
    ));
    errs.append(validate_app_armor_profile(
        sc.app_armor_profile.as_deref(),
        &path.child("appArmorProfile"),
    ));
    if let Some(p) = sc.supplemental_groups_policy.as_deref() {
        if !matches!(p, "Merge" | "Strict") {
            errs.push(FieldError::not_supported(
                &path.child("supplementalGroupsPolicy"),
                p,
                &["Merge", "Strict"],
            ));
        }
    }
    if let Some(p) = sc.se_linux_change_policy.as_deref() {
        if !matches!(p, "MountOption" | "Recursive") {
            errs.push(FieldError::not_supported(
                &path.child("seLinuxChangePolicy"),
                p,
                &["MountOption", "Recursive"],
            ));
        }
    }
    errs.append(validate_windows_security_context_options(
        sc.windows_options.as_deref(),
        &path.child("windowsOptions"),
    ));
    errs
}

const MAX_GMSA_CREDENTIAL_SPEC_LENGTH_KIB: usize = 64;
const MAX_GMSA_CREDENTIAL_SPEC_LENGTH: usize = MAX_GMSA_CREDENTIAL_SPEC_LENGTH_KIB * 1024;
const MAX_RUN_AS_USER_NAME_DOMAIN_LENGTH: usize = 256;
const MAX_RUN_AS_USER_NAME_USER_LENGTH: usize = 104;

/// `validNetBiosRegex`: `^[^\\/:\*\?"<>|\.][^\\/:\*\?"<>|]{0,14}$`.
fn is_valid_netbios_domain(domain: &str) -> bool {
    let mut chars = domain.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let forbidden = |c: char| matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|');
    if first == '.' || forbidden(first) {
        return false;
    }
    let mut count = 1usize;
    for c in chars {
        count += 1;
        if count > 15 || forbidden(c) {
            return false;
        }
    }
    true
}

/// `validWindowsUserDomainDNSRegex`: dot-separated ASCII alphanumeric/hyphen
/// labels of length 1..=63 starting and ending with ASCII alphanumeric.
fn is_valid_windows_user_domain_dns(domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    domain.split('.').all(|label| {
        let bytes = label.as_bytes();
        let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
            return false;
        };
        bytes.len() <= 63
            && first.is_ascii_alphanumeric()
            && last.is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    })
}

fn validate_windows_run_as_user_name(run_as: &str, up: &FieldPath, errs: &mut ErrorList) {
    if run_as.is_empty() {
        errs.push(FieldError::invalid(
            up,
            run_as,
            "runAsUserName cannot be an empty string",
        ));
    } else if run_as.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        errs.push(FieldError::invalid(
            up,
            run_as,
            "runAsUserName cannot contain control characters",
        ));
    } else if run_as.matches('\\').count() > 1 {
        errs.push(FieldError::invalid(
            up,
            run_as,
            "runAsUserName cannot contain more than one backslash",
        ));
    } else {
        let (has_domain, domain, user) = match run_as.split_once('\\') {
            Some((d, u)) => (true, d, u),
            None => (false, "", run_as),
        };
        if domain.len() >= MAX_RUN_AS_USER_NAME_DOMAIN_LENGTH {
            errs.push(FieldError::invalid(
                up,
                run_as,
                format!(
                    "runAsUserName's Domain length must be under {MAX_RUN_AS_USER_NAME_DOMAIN_LENGTH} characters"
                ),
            ));
        }
        if has_domain
            && !(is_valid_netbios_domain(domain) || is_valid_windows_user_domain_dns(domain))
        {
            errs.push(FieldError::invalid(
                up,
                run_as,
                "runAsUserName's Domain doesn't match the NetBios nor the DNS format",
            ));
        }
        if user.is_empty() {
            errs.push(FieldError::invalid(
                up,
                run_as,
                "runAsUserName's User cannot be empty",
            ));
        } else if user.len() > MAX_RUN_AS_USER_NAME_USER_LENGTH {
            errs.push(FieldError::invalid(
                up,
                run_as,
                format!(
                    "runAsUserName's User length must not be longer than {MAX_RUN_AS_USER_NAME_USER_LENGTH} characters"
                ),
            ));
        }
        if !user.is_empty() && user.bytes().all(|b| b == b'.' || b == b' ') {
            errs.push(FieldError::invalid(
                up,
                run_as,
                "runAsUserName's User cannot contain only periods or spaces",
            ));
        }
        if user.bytes().any(|b| {
            matches!(
                b,
                b'"' | b'/'
                    | b'\\'
                    | b':'
                    | b';'
                    | b'|'
                    | b'='
                    | b','
                    | b'+'
                    | b'*'
                    | b'?'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b'['
                    | b']'
            )
        }) {
            errs.push(FieldError::invalid(
                up,
                run_as,
                r#"runAsUserName's User cannot contain the following characters: "/\:;|=,+*?<>@[]"#,
            ));
        }
    }
}

/// `validateWindowsSecurityContextOptions` (`pkg/apis/core/validation/validation.go:8883-8960`).
fn validate_windows_security_context_options(
    wo: Option<&WindowsSecurityContextOptions>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(wo) = wo else {
        return errs;
    };
    if let Some(name) = wo.gmsa_credential_spec_name.as_deref() {
        errs.append(invalid_each(
            &path.child("gmsaCredentialSpecName"),
            name,
            is_dns1123_subdomain(name),
        ));
    }
    if let Some(spec) = wo.gmsa_credential_spec.as_deref() {
        let sp = path.child("gmsaCredentialSpec");
        if spec.is_empty() {
            errs.push(FieldError::invalid(
                &sp,
                spec,
                "gmsaCredentialSpec cannot be an empty string",
            ));
        } else if spec.len() > MAX_GMSA_CREDENTIAL_SPEC_LENGTH {
            errs.push(FieldError::invalid(
                &sp,
                spec,
                format!("gmsaCredentialSpec size must be under {MAX_GMSA_CREDENTIAL_SPEC_LENGTH_KIB} KiB"),
            ));
        }
    }
    if let Some(run_as) = wo.run_as_user_name.as_deref() {
        validate_windows_run_as_user_name(run_as, &path.child("runAsUserName"), &mut errs);
    }
    errs
}

/// `ValidateSecurityContext` for one container: user / group ids,
/// `procMount` (`Default` / `Unmasked`, the latter only with
/// `hostUsers: false`), seccomp and AppArmor profiles, Windows options, and
/// `allowPrivilegeEscalation: false` versus `privileged` / `CAP_SYS_ADMIN`.
///
/// `privileged` is allowed (the cluster-policy `capabilities` switch is a
/// kube-apiserver flag, on by default).
fn validate_security_context(
    sc: Option<&SecurityContext>,
    host_users: bool,
    allow_sys_admin_when_privilege_escalation_false: bool,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(sc) = sc else {
        return errs;
    };
    errs.append(validate_id(sc.run_as_user, &path.child("runAsUser")));
    errs.append(validate_id(sc.run_as_group, &path.child("runAsGroup")));
    if let Some(pm) = sc.proc_mount.as_deref() {
        let pp = path.child("procMount");
        if !matches!(pm, "Default" | "Unmasked") {
            errs.push(FieldError::not_supported(&pp, pm, &["Default", "Unmasked"]));
        }
        if host_users && pm == "Unmasked" {
            errs.push(FieldError::invalid(
                &pp,
                pm,
                "`hostUsers` must be false to use `Unmasked`",
            ));
        }
    }
    errs.append(validate_seccomp_profile(
        sc.seccomp_profile.as_deref(),
        &path.child("seccompProfile"),
    ));
    if sc.allow_privilege_escalation == Some(false) {
        if sc.privileged == Some(true) {
            errs.push(FieldError::invalid(
                path,
                BadValue::Omitted,
                "cannot set `allowPrivilegeEscalation` to false and `privileged` to true",
            ));
        }
        let adds_sys_admin = sc
            .capabilities
            .as_deref()
            .is_some_and(|c| c.add.iter().any(|a| a == "CAP_SYS_ADMIN"));
        if !allow_sys_admin_when_privilege_escalation_false && adds_sys_admin {
            errs.push(FieldError::invalid(
                path,
                BadValue::Omitted,
                "cannot set `allowPrivilegeEscalation` to false and `capabilities.Add` CAP_SYS_ADMIN",
            ));
        }
    }
    errs.append(validate_windows_security_context_options(
        sc.windows_options.as_deref(),
        &path.child("windowsOptions"),
    ));
    errs.append(validate_app_armor_profile(
        sc.app_armor_profile.as_deref(),
        &path.child("appArmorProfile"),
    ));
    errs
}

// ---------------------------------------------------------------------------
// Containers.
// ---------------------------------------------------------------------------

/// `supportedResizeResources` (sorted, `pkg/apis/core/validation/validation.go:3739`).
const SUPPORTED_RESIZE_RESOURCES: [&str; 2] = ["cpu", "memory"];
/// `supportedResizePolicies` (sorted, `pkg/apis/core/validation/validation.go:3740`).
const SUPPORTED_RESIZE_POLICIES: [&str; 2] = ["NotRequired", "RestartContainer"];

/// `validateResizePolicy` (`pkg/apis/core/validation/validation.go:3742`).
#[must_use]
pub fn validate_resize_policy(
    policy_list: &[ContainerResizePolicy],
    pod_restart_policy: &str,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, p) in policy_list.iter().enumerate() {
        if !seen.insert(p.resource_name.as_str()) {
            errs.push(FieldError::duplicate(&path.index(i), &p.resource_name));
        }
        match p.resource_name.as_str() {
            "cpu" | "memory" => {}
            "" => errs.push(FieldError::required(path, "")),
            other => errs.push(FieldError::not_supported(
                path,
                other,
                &SUPPORTED_RESIZE_RESOURCES,
            )),
        }
        match p.restart_policy.as_str() {
            "NotRequired" | "RestartContainer" => {}
            "" => errs.push(FieldError::required(path, "")),
            other => errs.push(FieldError::not_supported(
                path,
                other,
                &SUPPORTED_RESIZE_POLICIES,
            )),
        }
        if pod_restart_policy == "Never" && p.restart_policy != "NotRequired" {
            errs.push(FieldError::invalid(
                path,
                &p.restart_policy,
                "must be 'NotRequired' when pod `restartPolicy` is 'Never'",
            ));
        }
    }
    errs
}

/// `validateContainerCommon` (`pkg/apis/core/validation/validation.go:3997`).
#[allow(clippy::too_many_arguments)]
fn validate_container_common(
    c: &Container,
    vols: &ValidVolumes,
    pod_claim_names: &BTreeSet<&str>,
    pod_restart_policy: &str,
    host_users: bool,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let name_path = path.child("name");
    if c.name.is_empty() {
        errs.push(FieldError::required(&name_path, ""));
    } else {
        errs.append(validate_dns1123_label(&c.name, &name_path));
    }
    if c.image.is_empty() {
        errs.push(FieldError::required(&path.child("image"), ""));
    }
    match c.termination_message_policy.as_str() {
        "File" | "FallbackToLogsOnError" => {}
        "" => errs.push(FieldError::required(
            &path.child("terminationMessagePolicy"),
            "",
        )),
        other => errs.push(FieldError::not_supported(
            &path.child("terminationMessagePolicy"),
            other,
            &["File", "FallbackToLogsOnError"],
        )),
    }
    errs.append(validate_container_ports(&c.ports, &path.child("ports")));
    errs.append(validate_env(&c.env, &path.child("env")));
    errs.append(validate_env_from(&c.env_from, &path.child("envFrom")));
    errs.append(validate_volume_mounts(c, vols, &path.child("volumeMounts")));
    errs.append(validate_volume_devices(
        &c.volume_devices,
        &c.volume_mounts,
        vols,
        &path.child("volumeDevices"),
    ));
    errs.append(validate_pull_policy(
        &c.image_pull_policy,
        &path.child("imagePullPolicy"),
    ));
    errs.append(validate_resource_requirements_with(
        &c.resources,
        validate_container_resource_name,
        Some(pod_claim_names),
        opts,
        &path.child("resources"),
    ));
    errs.append(validate_resize_policy(
        &c.resize_policy,
        pod_restart_policy,
        &path.child("resizePolicy"),
    ));
    errs.append(validate_security_context(
        c.security_context.as_deref(),
        host_users,
        opts.allow_sys_admin_when_privilege_escalation_false,
        &path.child("securityContext"),
    ));
    errs
}

/// `AccumulateUniqueHostPorts` over one container list.
fn check_host_port_conflicts(containers: &[Container], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (ci, c) in containers.iter().enumerate() {
        let pp = path.index(ci).child("ports");
        for (pi, p) in c.ports.iter().enumerate() {
            if p.host_port == 0 {
                continue;
            }
            // `AccumulateUniqueHostPorts`: `<protocol>/<hostIP>/<hostPort>`.
            let key = format!("{}/{}/{}", p.protocol, p.host_ip, p.host_port);
            if !seen.insert(key.clone()) {
                errs.push(FieldError::duplicate(&pp.index(pi).child("hostPort"), key));
            }
        }
    }
    errs
}

/// `supportedContainerRestartPolicies` (sorted).
const CONTAINER_RESTART_POLICIES: [&str; 3] = ["Always", "Never", "OnFailure"];
/// `supportedContainerRestartRuleActionsWithRestartAllContainers` (sorted;
/// `RestartAllContainersOnContainerExits` is on by default in v1.37).
const CONTAINER_RESTART_RULE_ACTIONS: [&str; 2] = ["Restart", "RestartAllContainers"];
/// `supportedContainerRestartPolicyOperators` (sorted).
const CONTAINER_RESTART_RULE_OPERATORS: [&str; 2] = ["In", "NotIn"];

/// `validateContainerRestartPolicy` (`ContainerRestartRules` is on by
/// default in v1.37): a container-level `restartPolicy` is one of
/// `Always` / `Never` / `OnFailure` and is required when
/// `restartPolicyRules` are set (at most 20 rules, each with a supported
/// action and an `exitCodes` matcher of at most 255 values).
fn validate_container_restart_policy(
    policy: Option<&str>,
    rules: &[ContainerRestartRule],
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let rp = path.child("restartPolicy");
    match policy {
        None if rules.is_empty() => return errs,
        None => errs.push(FieldError::required(
            &rp,
            "must specify restartPolicy when restart rules are used",
        )),
        Some(p) if !CONTAINER_RESTART_POLICIES.contains(&p) => {
            errs.push(FieldError::not_supported(
                &rp,
                p,
                &CONTAINER_RESTART_POLICIES,
            ));
        }
        Some(_) => {}
    }
    let rules_path = path.child("restartPolicyRules");
    if rules.len() > 20 {
        errs.push(FieldError::too_many(
            &rules_path,
            i64::try_from(rules.len()).unwrap_or(i64::MAX),
            20,
        ));
    }
    for (i, rule) in rules.iter().enumerate() {
        let ip = rules_path.index(i);
        if !CONTAINER_RESTART_RULE_ACTIONS.contains(&rule.action.as_str()) {
            errs.push(FieldError::not_supported(
                &ip.child("action"),
                &rule.action,
                &CONTAINER_RESTART_RULE_ACTIONS,
            ));
        }
        match rule.exit_codes.as_deref() {
            Some(ec) => {
                let ep = ip.child("exitCodes");
                if !CONTAINER_RESTART_RULE_OPERATORS.contains(&ec.operator.as_str()) {
                    errs.push(FieldError::not_supported(
                        &ep.child("operator"),
                        &ec.operator,
                        &CONTAINER_RESTART_RULE_OPERATORS,
                    ));
                }
                if ec.values.len() > 255 {
                    errs.push(FieldError::too_many(
                        &ep.child("values"),
                        i64::try_from(ec.values.len()).unwrap_or(i64::MAX),
                        255,
                    ));
                }
            }
            None => errs.push(FieldError::required(
                &ip.child("exitCodes"),
                "must be specified",
            )),
        }
    }
    errs
}

/// `validateContainers`: at least one container, each valid (including its
/// container-level `restartPolicy` / `restartPolicyRules`), unique names,
/// probes, and host-port conflicts.
#[must_use]
pub fn validate_containers(
    containers: &[Container],
    vols: &ValidVolumes,
    path: &FieldPath,
) -> ErrorList {
    let empty_claims = BTreeSet::new();
    validate_containers_impl(
        containers,
        vols,
        &empty_claims,
        "Always",
        true,
        PodValidationOptions::POD,
        path,
    )
}

fn validate_containers_impl(
    containers: &[Container],
    vols: &ValidVolumes,
    pod_claim_names: &BTreeSet<&str>,
    pod_restart_policy: &str,
    host_users: bool,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if containers.is_empty() {
        errs.push(FieldError::required(path, ""));
        return errs;
    }
    let mut names = BTreeSet::new();
    for (i, c) in containers.iter().enumerate() {
        let ip = path.index(i);
        errs.append(validate_container_common(
            c,
            vols,
            pod_claim_names,
            pod_restart_policy,
            host_users,
            opts,
            &ip,
        ));
        if !names.insert(c.name.as_str()) {
            errs.push(FieldError::duplicate(&ip.child("name"), &c.name));
        }
        errs.append(validate_container_probes(c, &ip));
        errs.append(validate_container_restart_policy(
            c.restart_policy.as_deref(),
            &c.restart_policy_rules,
            &ip,
        ));
    }
    errs.append(check_host_port_conflicts(containers, path));
    errs
}

const INIT_FORBIDDEN: &str = "may not be set for init containers without restartPolicy=Always";

/// `validateInitContainers`: names unique across init and regular
/// containers; `restartPolicy` / `restartPolicyRules` per
/// `validateInitContainerRestartPolicy` (v1.37: `Always`, `OnFailure` and
/// `Never` are all accepted); probes and lifecycle only for restartable
/// (sidecar, `restartPolicy: Always`) ones; `resizePolicy` with
/// `RestartContainer` forbidden on non-sidecar init containers
/// (`pkg/apis/core/validation/validation.go:3923-3993`).
#[allow(clippy::too_many_arguments)]
fn validate_init_containers(
    inits: &[Container],
    regular: &[Container],
    vols: &ValidVolumes,
    pod_claim_names: &BTreeSet<&str>,
    pod_restart_policy: &str,
    host_users: bool,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut names: BTreeSet<&str> = regular.iter().map(|c| c.name.as_str()).collect();
    for (i, c) in inits.iter().enumerate() {
        let ip = path.index(i);
        errs.append(validate_container_common(
            c,
            vols,
            pod_claim_names,
            pod_restart_policy,
            host_users,
            opts,
            &ip,
        ));
        let rp = c.restart_policy.as_deref();
        match rp {
            None if !c.restart_policy_rules.is_empty() => errs.push(FieldError::required(
                &ip.child("restartPolicy"),
                "must specify restartPolicy when restart rules are used",
            )),
            None => {}
            Some(_) => errs.append(validate_container_restart_policy(
                rp,
                &c.restart_policy_rules,
                &ip,
            )),
        }
        let sidecar = rp == Some("Always");
        if names.contains(c.name.as_str()) {
            errs.push(FieldError::duplicate(&ip.child("name"), &c.name));
        } else if !c.name.is_empty() {
            names.insert(c.name.as_str());
        }
        errs.append(check_host_port_conflicts(std::slice::from_ref(c), path));
        if sidecar {
            errs.append(validate_container_probes(c, &ip));
        } else {
            let set = [
                ("lifecycle", c.lifecycle.is_some()),
                ("livenessProbe", c.liveness_probe.is_some()),
                ("readinessProbe", c.readiness_probe.is_some()),
                ("startupProbe", c.startup_probe.is_some()),
            ];
            for (name, _) in set.iter().filter(|(_, present)| *present) {
                errs.push(FieldError::forbidden(&ip.child(name), INIT_FORBIDDEN));
            }
            if !opts.allow_existing_restart_container_for_non_sidecar_init_container {
                for (j, p) in c.resize_policy.iter().enumerate() {
                    if p.restart_policy == "RestartContainer" {
                        errs.push(FieldError::invalid(
                            &ip.child("resizePolicy").index(j).child("restartPolicy"),
                            &p.restart_policy,
                            "must not be set to 'RestartContainer' for non-sidecar initContainers",
                        ));
                    }
                }
            }
        }
    }
    errs
}

/// Converts [`EphemeralContainerCommon`] to [`Container`] (mirrors Go's
/// `(*core.Container)(&ec.EphemeralContainerCommon)` cast at
/// `pkg/apis/core/validation/validation.go:3860`).
fn ephemeral_common_as_container(ec: &EphemeralContainerCommon) -> Container {
    Container {
        name: ec.name.clone(),
        image: ec.image.clone(),
        command: ec.command.clone(),
        args: ec.args.clone(),
        working_dir: ec.working_dir.clone(),
        ports: ec.ports.clone().unwrap_or_default(),
        env_from: ec.env_from.clone(),
        env: ec.env.clone(),
        resources: ec.resources.clone(),
        resize_policy: ec.resize_policy.clone().unwrap_or_default(),
        restart_policy: ec.restart_policy.clone(),
        restart_policy_rules: ec.restart_policy_rules.clone().unwrap_or_default(),
        volume_mounts: ec.volume_mounts.clone(),
        volume_devices: ec.volume_devices.clone(),
        liveness_probe: ec.liveness_probe.clone(),
        readiness_probe: ec.readiness_probe.clone(),
        startup_probe: ec.startup_probe.clone(),
        lifecycle: ec.lifecycle.clone(),
        termination_message_path: ec.termination_message_path.clone(),
        termination_message_policy: ec.termination_message_policy.clone(),
        image_pull_policy: ec.image_pull_policy.clone(),
        security_context: ec.security_context.clone(),
        stdin: ec.stdin,
        stdin_once: ec.stdin_once,
        tty: ec.tty,
        host_cgroup_namespace: ec.host_cgroup_namespace,
    }
}

/// `validateEphemeralContainers` (`pkg/apis/core/validation/validation.go:3840-3920`).
#[allow(clippy::too_many_arguments)]
fn validate_ephemeral_containers(
    ephemeral: &[EphemeralContainer],
    regular: &[Container],
    inits: &[Container],
    vols: &ValidVolumes,
    pod_claim_names: &BTreeSet<&str>,
    pod_restart_policy: &str,
    host_users: bool,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if ephemeral.is_empty() {
        return errs;
    }
    let mut other_names: BTreeSet<&str> = BTreeSet::new();
    let mut all_names: BTreeSet<&str> = BTreeSet::new();
    for c in regular.iter().chain(inits) {
        other_names.insert(c.name.as_str());
        all_names.insert(c.name.as_str());
    }
    let disallowed_msg = "cannot be set for an Ephemeral Container";
    for (i, ec) in ephemeral.iter().enumerate() {
        let ip = path.index(i);
        let common = &ec.ephemeral_container_common;
        let ctr = ephemeral_common_as_container(common);
        errs.append(validate_container_common(
            &ctr,
            vols,
            pod_claim_names,
            pod_restart_policy,
            host_users,
            opts,
            &ip,
        ));
        // `validateContainerOnlyForPod` (`validation.go:3864,4565`).
        if common.image.trim() != common.image {
            errs.push(FieldError::invalid(
                &ip.child("image"),
                &common.image,
                "must not have leading or trailing whitespace",
            ));
        }
        // Ephemeral containers must have a name unique across all container types.
        if all_names.contains(common.name.as_str()) {
            errs.push(FieldError::duplicate(&ip.child("name"), &common.name));
        } else {
            all_names.insert(common.name.as_str());
        }
        // Target container must exist and be non-ephemeral (`validation.go:3874`).
        if !ec.target_container_name.is_empty()
            && !other_names.contains(ec.target_container_name.as_str())
        {
            errs.push(FieldError::not_found(
                &ip.child("targetContainerName"),
                &ec.target_container_name,
            ));
        }
        // `allowedEphemeralContainerFields` (`validation.go:96-119,3881,3901-3920`):
        // compares each forbidden field against its Go zero value (`nil` slice
        // != `[]`, so explicitly empty `ports: []` / `resizePolicy: []` /
        // `restartPolicyRules: []` / `resources.claims: []` are forbidden).
        let disallowed = [
            ("ports", common.ports.is_some()),
            (
                "resources",
                common.resources != ResourceRequirements::default(),
            ),
            ("resizePolicy", common.resize_policy.is_some()),
            ("restartPolicy", common.restart_policy.is_some()),
            ("restartPolicyRules", common.restart_policy_rules.is_some()),
            ("livenessProbe", common.liveness_probe.is_some()),
            ("readinessProbe", common.readiness_probe.is_some()),
            ("startupProbe", common.startup_probe.is_some()),
            ("lifecycle", common.lifecycle.is_some()),
        ];
        for (field, present) in disallowed {
            if present {
                errs.push(FieldError::forbidden(&ip.child(field), disallowed_msg));
            }
        }
        // VolumeMount subpaths are disallowed (`validation.go:3886-3893`).
        let vmp = ip.child("volumeMounts");
        for (j, vm) in common.volume_mounts.iter().enumerate() {
            let jp = vmp.index(j);
            if !vm.sub_path.is_empty() {
                errs.push(FieldError::forbidden(&jp.child("subPath"), disallowed_msg));
            }
            if !vm.sub_path_expr.is_empty() {
                errs.push(FieldError::forbidden(
                    &jp.child("subPathExpr"),
                    disallowed_msg,
                ));
            }
        }
    }
    errs
}

// ---------------------------------------------------------------------------
// Volumes.
// ---------------------------------------------------------------------------

/// Every `VolumeSource` member in upstream `validateVolumeSource` order.
fn volume_source_kinds(s: &VolumeSource) -> [(&'static str, bool); 30] {
    [
        ("hostPath", s.host_path.is_some()),
        ("emptyDir", s.empty_dir.is_some()),
        ("gitRepo", s.git_repo.is_some()),
        ("gcePersistentDisk", s.gce_persistent_disk.is_some()),
        ("awsElasticBlockStore", s.aws_elastic_block_store.is_some()),
        ("secret", s.secret.is_some()),
        ("nfs", s.nfs.is_some()),
        ("iscsi", s.iscsi.is_some()),
        ("glusterfs", s.glusterfs.is_some()),
        ("persistentVolumeClaim", s.persistent_volume_claim.is_some()),
        ("rbd", s.rbd.is_some()),
        ("quobyte", s.quobyte.is_some()),
        ("cephfs", s.cephfs.is_some()),
        ("cinder", s.cinder.is_some()),
        ("flocker", s.flocker.is_some()),
        ("flexVolume", s.flex_volume.is_some()),
        ("downwardAPI", s.downward_api.is_some()),
        ("fc", s.fc.is_some()),
        ("azureFile", s.azure_file.is_some()),
        ("configMap", s.config_map.is_some()),
        ("vsphereVolume", s.vsphere_volume.is_some()),
        ("photonPersistentDisk", s.photon_persistent_disk.is_some()),
        ("portworxVolume", s.portworx_volume.is_some()),
        ("azureDisk", s.azure_disk.is_some()),
        ("storageos", s.storageos.is_some()),
        ("projected", s.projected.is_some()),
        ("scaleIO", s.scale_io.is_some()),
        ("csi", s.csi.is_some()),
        ("ephemeral", s.ephemeral.is_some()),
        ("image", s.image.is_some()),
    ]
}

fn validate_mode(mode: Option<i32>, path: &FieldPath) -> ErrorList {
    match mode {
        Some(m) if !(0..=0o777).contains(&m) => {
            FieldError::invalid(path, m, FILE_MODE_ERROR_MSG).into()
        }
        _ => ErrorList::new(),
    }
}

/// `validateKeyToPath` over an `items` list.
fn validate_items(items: &[KeyToPath], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, kp) in items.iter().enumerate() {
        let ip = path.index(i);
        if kp.key.is_empty() {
            errs.push(FieldError::required(&ip.child("key"), ""));
        }
        if kp.path.is_empty() {
            errs.push(FieldError::required(&ip.child("path"), ""));
        }
        errs.append(validate_local_non_reserved_path(
            &kp.path,
            &ip.child("path"),
        ));
        errs.append(validate_mode(kp.mode, &ip.child("mode")));
        errs.append(validate_id(kp.user, &ip.child("user")));
    }
    errs
}

/// `validContainerResourceFieldPathExpressions`, sorted as `sets.List`
/// returns them for the `NotSupported` list.
const CONTAINER_RESOURCE_FIELD_PATHS: [&str; 6] = [
    "limits.cpu",
    "limits.ephemeral-storage",
    "limits.memory",
    "requests.cpu",
    "requests.ephemeral-storage",
    "requests.memory",
];

/// `validContainerResourceDivisorForMemory` (also used for ephemeral
/// storage and huge pages).
const BYTE_RESOURCE_DIVISORS: [&str; 13] = [
    "1", "1k", "1M", "1G", "1T", "1P", "1E", "1Ki", "1Mi", "1Gi", "1Ti", "1Pi", "1Ei",
];

/// `validateContainerResourceDivisor` (an unset / zero divisor is valid).
fn validate_container_resource_divisor(
    resource: &str,
    divisor: &Quantity,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if divisor.is_zero() {
        return errs;
    }
    let d = divisor.as_str();
    let dp = path.child("divisor");
    let bad = |what: &str| {
        FieldError::invalid(
            &dp,
            resource,
            format!(
                "only divisor's values 1, 1k, 1M, 1G, 1T, 1P, 1E, 1Ki, 1Mi, 1Gi, 1Ti, 1Pi, 1Ei are supported with the {what} resource"
            ),
        )
    };
    match resource {
        "limits.cpu" | "requests.cpu" if !matches!(d, "1m" | "1") => {
            errs.push(FieldError::invalid(
                &dp,
                resource,
                "only divisor's values 1m and 1 are supported with the cpu resource",
            ));
        }
        "limits.memory" | "requests.memory" if !BYTE_RESOURCE_DIVISORS.contains(&d) => {
            errs.push(bad("memory"));
        }
        "limits.ephemeral-storage" | "requests.ephemeral-storage"
            if !BYTE_RESOURCE_DIVISORS.contains(&d) =>
        {
            errs.push(bad("local ephemeral storage"));
        }
        _ => {}
    }
    if (resource.starts_with("requests.hugepages-") || resource.starts_with("limits.hugepages-"))
        && !BYTE_RESOURCE_DIVISORS.contains(&d)
    {
        errs.push(bad("hugepages"));
    }
    errs
}

/// `validateContainerResourceFieldSelector` (`pkg/apis/core/validation/validation.go:2965`)
/// with the downward-API huge-page prefixes: when `volume` is `true`,
/// `containerName` is required; then `resource` (one of the container resource
/// paths or a `requests.hugepages-` / `limits.hugepages-` prefix); then the
/// divisor.
fn validate_container_resource_field_selector(
    fs: &ResourceFieldSelector,
    path: &FieldPath,
    volume: bool,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let r = fs.resource.as_str();
    if volume && fs.container_name.is_empty() {
        errs.push(FieldError::required(&path.child("containerName"), ""));
    } else if r.is_empty() {
        errs.push(FieldError::required(&path.child("resource"), ""));
    } else if !CONTAINER_RESOURCE_FIELD_PATHS.contains(&r)
        && !r.starts_with("requests.hugepages-")
        && !r.starts_with("limits.hugepages-")
    {
        errs.push(FieldError::not_supported(
            &path.child("resource"),
            r,
            &CONTAINER_RESOURCE_FIELD_PATHS,
        ));
    }
    errs.append(validate_container_resource_divisor(r, &fs.divisor, path));
    errs
}

/// `validateDownwardAPIVolumeFile` (`pkg/apis/core/validation/validation.go:1126`;
/// errors are reported under the *source* path, not `items[i]`, like upstream).
fn validate_downward_api_file(f: &DownwardAPIVolumeFile, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let pp = path.child("path");
    if f.path.is_empty() {
        errs.push(FieldError::required(&pp, ""));
    }
    errs.append(validate_local_non_reserved_path(&f.path, &pp));
    match (f.field_ref.as_deref(), f.resource_field_ref.as_deref()) {
        (Some(fr), rf) => {
            errs.append(validate_object_field_selector(
                fr,
                &VOLUME_DOWNWARD_API_FIELD_PATHS,
                &path.child("fieldRef"),
            ));
            if rf.is_some() {
                errs.push(FieldError::invalid(
                    path,
                    "resource",
                    "fieldRef and resourceFieldRef can not be specified simultaneously",
                ));
            }
        }
        (None, Some(rf)) => errs.append(validate_container_resource_field_selector(
            rf,
            &path.child("resourceFieldRef"),
            true,
        )),
        (None, None) => errs.push(FieldError::required(
            path,
            "one of fieldRef and resourceFieldRef is required",
        )),
    }
    errs.append(validate_mode(f.mode, &path.child("mode")));
    errs.append(validate_id(f.user, &path.child("user")));
    errs
}

/// `json.Marshal` of a `metav1.LabelSelector` (`omitempty` on both lists
/// and on `values`).
fn label_selector_json(s: &LabelSelector) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(m) = s.match_labels.as_ref().filter(|m| !m.is_empty()) {
        parts.push(format!("\"matchLabels\":{}", json_string_map(m)));
    }
    if !s.match_expressions.is_empty() {
        let exprs: Vec<String> = s
            .match_expressions
            .iter()
            .map(|r| {
                let values = if r.values.is_empty() {
                    String::new()
                } else {
                    format!(",\"values\":{}", json_string_list(&r.values))
                };
                format!(
                    "{{\"key\":{},\"operator\":{}{values}}}",
                    json_quote(&r.key),
                    json_quote(&r.operator)
                )
            })
            .collect();
        parts.push(format!("\"matchExpressions\":[{}]", exprs.join(",")));
    }
    format!("{{{}}}", parts.join(","))
}

/// `json.Marshal(*core.ClusterTrustBundleProjection)` (internal type: Go
/// field names, no `omitempty`).
fn cluster_trust_bundle_json(c: &ClusterTrustBundleProjection) -> String {
    let opt = |v: Option<&str>| v.map_or_else(|| "null".to_owned(), json_quote);
    let sel = c
        .label_selector
        .as_deref()
        .map_or_else(|| "null".to_owned(), label_selector_json);
    let optional = c
        .optional
        .map_or("null", |b| if b { "true" } else { "false" });
    let user = c.user.map_or_else(|| "null".to_owned(), |u| u.to_string());
    format!(
        "{{\"Name\":{},\"SignerName\":{},\"LabelSelector\":{sel},\"Optional\":{optional},\"Path\":{},\"User\":{user}}}",
        opt(c.name.as_deref()),
        opt(c.signer_name.as_deref()),
        json_quote(&c.path),
    )
}

/// `ValidateSignerName`: `<fqdn>/<path>` where the domain is at least two
/// DNS-1123 labels (at most 253 bytes) and the path is DNS-1123 subdomains
/// separated by dots; at most 571 bytes overall.
fn validate_signer_name(signer: &str, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if signer.is_empty() {
        errs.push(FieldError::required(path, ""));
        return errs;
    }
    let mut segments = signer.split('/');
    let (Some(domain), Some(rest), None) = (segments.next(), segments.next(), segments.next())
    else {
        errs.push(FieldError::invalid(
            path,
            signer,
            "must be a fully qualified domain and path of the form 'example.com/signer-name'",
        ));
        return errs;
    };
    if domain.len() > DNS1123_SUBDOMAIN_MAX_LENGTH {
        errs.push(FieldError::too_long(path, SIGNER_DOMAIN_MAX_LENGTH));
    }
    let mut domain_labels = 0_usize;
    for lbl in domain.split('.') {
        domain_labels += 1;
        let msgs = is_dns1123_label(lbl);
        if !msgs.is_empty() {
            for m in msgs {
                errs.push(FieldError::invalid(
                    path,
                    domain,
                    format!("validating label {lbl:?}: {m}"),
                ));
            }
            break;
        }
    }
    if domain_labels < 2 {
        errs.push(FieldError::invalid(
            path,
            domain,
            "should be a domain with at least two segments separated by dots",
        ));
    }
    for lbl in rest.split('.') {
        let msgs = is_dns1123_subdomain(lbl);
        if !msgs.is_empty() {
            for m in msgs {
                errs.push(FieldError::invalid(
                    path,
                    rest,
                    format!("validating label {lbl:?}: {m}"),
                ));
            }
            break;
        }
    }
    if signer.len() > SIGNER_NAME_MAX_LENGTH {
        errs.push(FieldError::too_long(path, SIGNER_NAME_MAX_LENGTH_I64));
    }
    errs
}

/// `ValidateSignerName`'s domain limit (`DNS1123SubdomainMaxLength`).
const SIGNER_DOMAIN_MAX_LENGTH: i64 = 253;
/// `ValidateSignerName`'s overall limit: domain (253) + `/` + a
/// `<namespace>.<name>` path (63 + `.` + 253).
const SIGNER_NAME_MAX_LENGTH: usize =
    DNS1123_SUBDOMAIN_MAX_LENGTH + 1 + DNS1123_SUBDOMAIN_MAX_LENGTH + DNS1123_LABEL_MAX_LENGTH + 1;
/// [`SIGNER_NAME_MAX_LENGTH`] as the `field.TooLong` limit.
const SIGNER_NAME_MAX_LENGTH_I64: i64 = 571;
const _: () = assert!(SIGNER_NAME_MAX_LENGTH == 571);
const _: () = assert!(DNS1123_SUBDOMAIN_MAX_LENGTH == 253);

/// `IsKubernetesSignerName`: the signer's host is `kubernetes.io` or a
/// subdomain of it.
fn is_kubernetes_signer_name(signer: &str) -> bool {
    let host = signer.split_once('/').map_or(signer, |(h, _)| h);
    host == "kubernetes.io" || host.ends_with(".kubernetes.io")
}

/// `ValidateClusterTrustBundleName(extractSignerNameFromClusterTrustBundleName(name))`:
/// a name containing `:` is `<signer with / as :>:<dns subdomain>`;
/// otherwise a plain DNS subdomain.
fn cluster_trust_bundle_name_errors(name: &str) -> Vec<String> {
    match name.rfind(':') {
        Some(0) => {
            vec!["ClusterTrustBundle without signer name must not have \":\" in its name".into()]
        }
        Some(split) => {
            let signer = name.get(..split).unwrap_or_default().replace(':', "/");
            let prefix = format!("{}:", signer.replace('/', ":"));
            match name.strip_prefix(prefix.as_str()) {
                Some(rest) => name_is_dns_subdomain(rest, false),
                None => vec![format!(
                    "ClusterTrustBundle for signerName {signer} must be named with prefix {prefix}"
                )],
            }
        }
        None => name_is_dns_subdomain(name, false),
    }
}

/// The `clusterTrustBundle` arm of `validateProjectionSources`: exactly
/// one of `name` (a valid ClusterTrustBundle name, no `labelSelector`) or
/// `signerName` (a valid signer name plus a valid `labelSelector`), and a
/// non-empty, relative `path` without `..`.
fn validate_cluster_trust_bundle_projection(
    c: &ClusterTrustBundleProjection,
    pp: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    match (c.name.as_deref(), c.signer_name.as_deref()) {
        (Some(_), Some(_)) => errs.push(FieldError::invalid(
            pp,
            BadValue::GoSyntax(cluster_trust_bundle_json(c)),
            "only one of name and signerName may be used",
        )),
        (Some(name), None) => {
            let np = pp.child("name");
            if name.is_empty() {
                errs.push(FieldError::required(&np, "must be a valid object name"));
            }
            for m in cluster_trust_bundle_name_errors(name) {
                errs.push(FieldError::invalid(
                    &np,
                    name,
                    format!("not a valid clustertrustbundlename: {m}"),
                ));
            }
            if let Some(sel) = c.label_selector.as_deref() {
                errs.push(FieldError::invalid(
                    &pp.child("labelSelector"),
                    BadValue::GoSyntax(label_selector_json(sel)),
                    "labelSelector must be unset if name is specified",
                ));
            }
        }
        (None, Some(signer)) => {
            let sp = pp.child("signerName");
            if signer.is_empty() {
                errs.push(FieldError::required(&sp, "must be a valid signer name"));
            }
            errs.append(validate_signer_name(signer, &sp));
            errs.append(validate_label_selector(
                c.label_selector.as_deref(),
                &pp.child("labelSelector"),
            ));
        }
        (None, None) => errs.push(FieldError::required(
            pp,
            "either name or signerName must be specified",
        )),
    }
    let path_p = pp.child("path");
    if c.path.is_empty() {
        errs.push(FieldError::required(&path_p, ""));
    }
    errs.append(validate_id(c.user, &pp.child("user")));
    errs.append(validate_local_non_reserved_path(&c.path, &path_p));
    errs
}

/// `PodCertificateProjection.keyType` values: exactly the key types the
/// kubelet can generate (`rk_authn::POD_CERTIFICATE_KEY_TYPES`, pinned
/// equal by the `rk-apiserver` `pod_certificate` suite). Upstream also lists
/// `RSA3072`, `RSA4096` and `ECDSAP521`; `ring` cannot generate those, so
/// they are refused here instead of producing Pods that can never mount.
const POD_CERTIFICATE_KEY_TYPES: [&str; 3] = ["ECDSAP256", "ECDSAP384", "ED25519"];

/// `certificates.MaxMaxExpirationSeconds` (91 days).
const MAX_MAX_EXPIRATION_SECONDS: i32 = 91 * 24 * 60 * 60;
/// `certificates.KubernetesMaxMaxExpirationSeconds` (24 hours).
const KUBERNETES_MAX_MAX_EXPIRATION_SECONDS: i32 = 24 * 60 * 60;

/// The scalar part of the `podCertificate` arm of
/// `validateProjectionSources`: a valid `signerName`, a supported
/// `keyType`, `user`, `maxExpirationSeconds` bounds (`[3600, 91d]`, or
/// `[3600, 24h]` for `kubernetes.io/` signers) and `userAnnotations`
/// (annotation-style qualified-name keys, 256 KiB total; copied verbatim to
/// `PodCertificateRequest.spec.unverifiedUserAnnotations`). The output paths
/// (at least one of `credentialBundlePath` / `keyPath` /
/// `certificateChainPath`) are checked by the caller, which also tracks
/// duplicates.
fn validate_pod_certificate_projection(c: &PodCertificateProjection, pp: &FieldPath) -> ErrorList {
    let mut errs = validate_signer_name(&c.signer_name, &pp.child("signerName"));
    errs.append(validate_id(c.user, &pp.child("user")));
    if !POD_CERTIFICATE_KEY_TYPES.contains(&c.key_type.as_str()) {
        errs.push(FieldError::not_supported(
            &pp.child("keyType"),
            &c.key_type,
            &POD_CERTIFICATE_KEY_TYPES,
        ));
    }
    if let Some(e) = c.max_expiration_seconds {
        let ep = pp.child("maxExpirationSeconds");
        if e < 3600 {
            errs.push(FieldError::invalid(
                &ep,
                i64::from(e),
                "if provided, maxExpirationSeconds must be >= 3600",
            ));
        }
        let max = if is_kubernetes_signer_name(&c.signer_name) {
            KUBERNETES_MAX_MAX_EXPIRATION_SECONDS
        } else {
            MAX_MAX_EXPIRATION_SECONDS
        };
        if e > max {
            errs.push(FieldError::invalid(
                &ep,
                i64::from(e),
                format!("if provided, maxExpirationSeconds must be <= {max}"),
            ));
        }
    }
    errs.append(validate_annotations(
        c.user_annotations.as_ref(),
        &pp.child("userAnnotations"),
    ));
    errs
}

/// The `serviceAccountToken` arm of `validateProjectionSources`:
/// `expirationSeconds` in `600..=2^32` and a non-empty, relative `path`
/// without `..`, reported on the volume-level `projected.path` (`vp`), not
/// on the source, like upstream.
fn validate_service_account_token_projection(
    t: &ServiceAccountTokenProjection,
    pp: &FieldPath,
    vp: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let ep = pp.child("expirationSeconds");
    match t.expiration_seconds {
        None => errs.push(FieldError::required(&ep, "")),
        Some(e) => {
            if e < 10 * 60 {
                errs.push(FieldError::invalid(
                    &ep,
                    e,
                    "may not specify a duration less than 10 minutes",
                ));
            }
            if e > 1 << 32 {
                errs.push(FieldError::invalid(
                    &ep,
                    e,
                    "may not specify a duration larger than 2^32 seconds",
                ));
            }
        }
    }
    let path_p = vp.child("path");
    if t.path.is_empty() {
        errs.push(FieldError::required(&path_p, ""));
    } else {
        errs.append(validate_local_non_reserved_path(&t.path, &path_p));
    }
    errs.append(validate_id(t.user, &pp.child("user")));
    errs
}

/// `validateProjectionSources`: one source kind per entry; `secret` /
/// `configMap` names and items; `downwardAPI` files;
/// `serviceAccountToken` with `expirationSeconds` in `600..=2^32` and a
/// non-empty, relative `path` without `..` (reported on the volume's
/// `projected.path`, like upstream); `clusterTrustBundle` and
/// `podCertificate` projections; and no duplicate target paths.
fn validate_projection_sources(x: &ProjectedVolumeSource, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    // Upstream only records non-empty paths, except for
    // `clusterTrustBundle.path` (`allow_empty`).
    let mut claim = |p: &str, value: BadValue, allow_empty: bool, errs: &mut ErrorList| {
        if (allow_empty || !p.is_empty()) && !all_paths.insert(p.to_owned()) {
            errs.push(FieldError::invalid(
                path,
                value,
                "conflicting duplicate paths",
            ));
        }
    };
    for (i, src) in x.sources.iter().flatten().enumerate() {
        let sp = path.child("sources").index(i);
        let mut n = 0;
        let refs = [
            (
                "secret",
                src.secret
                    .as_deref()
                    .map(|s| (&s.local_object_reference.name, &s.items)),
            ),
            (
                "configMap",
                src.config_map
                    .as_deref()
                    .map(|s| (&s.local_object_reference.name, &s.items)),
            ),
        ];
        for (kind, r) in refs {
            let Some((name, items)) = r else {
                continue;
            };
            n += 1;
            let pp = sp.child(kind);
            if name.is_empty() {
                errs.push(FieldError::required(&pp.child("name"), ""));
            }
            errs.append(validate_items(items, &pp.child("items")));
            for kp in items {
                claim(&kp.path, BadValue::from(name), false, &mut errs);
            }
        }
        if let Some(d) = src.downward_api.as_deref() {
            n += 1;
            let pp = sp.child("downwardAPI");
            for f in &d.items {
                errs.append(validate_downward_api_file(f, &pp));
                claim(&f.path, BadValue::from(&f.path), false, &mut errs);
            }
        }
        if let Some(t) = src.service_account_token.as_deref() {
            n += 1;
            errs.append(validate_service_account_token_projection(
                t,
                &sp.child("serviceAccountToken"),
                path,
            ));
        }
        if let Some(c) = src.cluster_trust_bundle.as_deref() {
            n += 1;
            errs.append(validate_cluster_trust_bundle_projection(
                c,
                &sp.child("clusterTrustBundle"),
            ));
            claim(&c.path, BadValue::from(&c.path), true, &mut errs);
        }
        if let Some(c) = src.pod_certificate.as_deref() {
            n += 1;
            let pp = sp.child("podCertificate");
            errs.append(validate_pod_certificate_projection(c, &pp));
            let outputs = [
                (&c.credential_bundle_path, "credentialBundlePath"),
                (&c.key_path, "keyPath"),
                (&c.certificate_chain_path, "certificateChainPath"),
            ];
            let mut num_paths = 0;
            for (p, field) in outputs {
                if p.is_empty() {
                    continue;
                }
                num_paths += 1;
                errs.append(validate_local_non_reserved_path(p, &pp.child(field)));
                claim(p, BadValue::from(p), false, &mut errs);
            }
            if num_paths == 0 {
                errs.push(FieldError::required(
                    &pp,
                    "specify at least one of credentialBundlePath, keyPath, and certificateChainPath",
                ));
            }
        }
        if n > 1 {
            errs.push(FieldError::forbidden(
                &sp,
                "may not specify more than 1 volume type per source",
            ));
        }
    }
    errs
}

const HOST_PATH_TYPES: [&str; 8] = [
    "",
    "BlockDevice",
    "CharDevice",
    "Directory",
    "DirectoryOrCreate",
    "File",
    "FileOrCreate",
    "Socket",
];

/// Per-source checks for the sources Phase-1 workloads use.
fn validate_volume_source_fields(s: &VolumeSource, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if let Some(h) = s.host_path.as_deref() {
        let p = path.child("hostPath");
        if h.path.is_empty() {
            errs.push(FieldError::required(&p.child("path"), ""));
        } else {
            if h.path.split('/').any(|seg| seg == "..") {
                errs.push(FieldError::invalid(
                    &p.child("path"),
                    &h.path,
                    "must not contain '..'",
                ));
            }
            let ty = h.type_.as_deref().unwrap_or_default();
            if !HOST_PATH_TYPES.contains(&ty) {
                errs.push(FieldError::not_supported(
                    &p.child("type"),
                    ty,
                    &HOST_PATH_TYPES,
                ));
            }
        }
    }
    if let Some(e) = s.empty_dir.as_deref() {
        if e.size_limit
            .as_ref()
            .is_some_and(|q| *q < Quantity::default())
        {
            errs.push(FieldError::forbidden(
                &path.child("emptyDir").child("sizeLimit"),
                "SizeLimit field must be a valid resource quantity",
            ));
        }
    }
    if let Some(x) = s.secret.as_deref() {
        let p = path.child("secret");
        if x.secret_name.is_empty() {
            errs.push(FieldError::required(&p.child("secretName"), ""));
        }
        errs.append(validate_mode(x.default_mode, &p.child("defaultMode")));
        errs.append(validate_items(&x.items, &p.child("items")));
    }
    if let Some(x) = s.config_map.as_deref() {
        let p = path.child("configMap");
        if x.local_object_reference.name.is_empty() {
            errs.push(FieldError::required(&p.child("name"), ""));
        }
        errs.append(validate_mode(x.default_mode, &p.child("defaultMode")));
        errs.append(validate_items(&x.items, &p.child("items")));
    }
    errs.append(validate_other_sources(s, path));
    errs
}

fn validate_other_sources(s: &VolumeSource, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if let Some(x) = s.persistent_volume_claim.as_deref() {
        if x.claim_name.is_empty() {
            errs.push(FieldError::required(
                &path.child("persistentVolumeClaim").child("claimName"),
                "",
            ));
        }
    }
    if let Some(x) = s.downward_api.as_deref() {
        let p = path.child("downwardAPI");
        errs.append(validate_mode(x.default_mode, &p.child("defaultMode")));
        errs.append(validate_id(x.default_user, &p.child("defaultUser")));
        for f in &x.items {
            errs.append(validate_downward_api_file(f, &p));
        }
    }
    if let Some(x) = s.projected.as_deref() {
        let p = path.child("projected");
        errs.append(validate_mode(x.default_mode, &p.child("defaultMode")));
        errs.append(validate_id(x.default_user, &p.child("defaultUser")));
        errs.append(validate_projection_sources(x, &p));
    }
    if let Some(x) = s.image.as_deref() {
        let p = path.child("image");
        if x.reference.is_empty() {
            errs.push(FieldError::required(&p.child("reference"), ""));
        }
        errs.append(validate_pull_policy(&x.pull_policy, &p.child("pullPolicy")));
    }
    errs
}

/// `validateVolumeSource`: exactly one source, plus per-source checks.
fn validate_volume_source(s: &VolumeSource, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut n = 0;
    for (name, present) in volume_source_kinds(s) {
        if !present {
            continue;
        }
        if n > 0 {
            errs.push(FieldError::forbidden(
                &path.child(name),
                "may not specify more than 1 volume type",
            ));
        }
        n += 1;
    }
    if n == 0 {
        errs.push(FieldError::required(path, "must specify a volume type"));
    }
    errs.append(validate_volume_source_fields(s, path));
    errs
}

/// `ValidateVolumes`: DNS-1123 label names, unique, one source each.
/// Returns the volumes that validated cleanly (mounts and devices may only
/// reference those) and the errors.
#[must_use]
pub fn validate_volumes(volumes: &[Volume], path: &FieldPath) -> (ValidVolumes, ErrorList) {
    let mut errs = ErrorList::new();
    let mut names = ValidVolumes::new();
    for (i, v) in volumes.iter().enumerate() {
        let ip = path.index(i);
        let name_path = ip.child("name");
        let mut el = validate_volume_source(&v.volume_source, &ip);
        if v.name.is_empty() {
            el.push(FieldError::required(&name_path, ""));
        } else {
            el.append(validate_dns1123_label(&v.name, &name_path));
        }
        if names.contains_key(&v.name) {
            el.push(FieldError::duplicate(&name_path, &v.name));
        }
        if el.is_empty() {
            let block = v.volume_source.persistent_volume_claim.is_some()
                || v.volume_source.ephemeral.is_some();
            names.insert(v.name.clone(), block);
        } else {
            errs.append(el);
        }
    }
    (names, errs)
}

// ---------------------------------------------------------------------------
// Pod spec.
// ---------------------------------------------------------------------------

fn validate_restart_policy(p: &str, path: &FieldPath) -> ErrorList {
    match p {
        "Always" | "OnFailure" | "Never" => ErrorList::new(),
        "" => FieldError::required(path, "").into(),
        _ => FieldError::not_supported(path, p, &["Always", "OnFailure", "Never"]).into(),
    }
}

fn validate_dns_policy(p: &str, path: &FieldPath) -> ErrorList {
    match p {
        "ClusterFirstWithHostNet" | "ClusterFirst" | "Default" | "None" => ErrorList::new(),
        "" => FieldError::required(path, "").into(),
        _ => FieldError::not_supported(
            path,
            p,
            &["ClusterFirstWithHostNet", "ClusterFirst", "Default", "None"],
        )
        .into(),
    }
}

/// `validatePodHostNetworkDeps`: with `hostNetwork`, every container
/// port's `hostPort` must equal its `containerPort`. In a template
/// ([`PodValidationOptions::TEMPLATE`]) `hostPort: 0` is accepted because
/// `SetDefaults_Pod` fills it when the Pod is created; any other mismatch
/// is reported on `hostPort`.
fn validate_host_network(
    spec: &PodSpec,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if !spec.host_network {
        return errs;
    }
    let cp = path.child("containers");
    for (i, c) in spec.containers.iter().flatten().enumerate() {
        for (j, p) in c.ports.iter().enumerate() {
            if (opts.resource_is_pod || p.host_port != 0) && p.host_port != p.container_port {
                errs.push(FieldError::invalid(
                    &cp.index(i).child("ports").index(j).child("hostPort"),
                    p.host_port,
                    "must match `containerPort` when `hostNetwork` is true",
                ));
            }
        }
    }
    errs
}

/// `MaxDNSNameservers`.
const MAX_DNS_NAMESERVERS: usize = 3;
/// `MaxDNSSearchPaths`.
const MAX_DNS_SEARCH_PATHS: usize = 32;
/// `MaxDNSSearchListChars`.
const MAX_DNS_SEARCH_LIST_CHARS: usize = 2048;

/// `validatePodDNSConfig`: `dnsPolicy: None` requires `dnsConfig` with at
/// least one nameserver; at most 3 valid nameserver IPs, at most 32 search
/// paths (2048 characters), and named options. Search-domain syntax is not
/// checked.
fn validate_pod_dns_config(
    cfg: Option<&PodDNSConfig>,
    dns_policy: &str,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if dns_policy == "None" {
        let Some(cfg) = cfg else {
            errs.push(FieldError::required(
                path,
                "must provide `dnsConfig` when `dnsPolicy` is None",
            ));
            return errs;
        };
        if cfg.nameservers.is_empty() {
            errs.push(FieldError::required(
                &path.child("nameservers"),
                "must provide at least one DNS nameserver when `dnsPolicy` is None",
            ));
            return errs;
        }
    }
    let Some(cfg) = cfg else {
        return errs;
    };
    let np = path.child("nameservers");
    if cfg.nameservers.len() > MAX_DNS_NAMESERVERS {
        errs.push(FieldError::invalid(
            &np,
            BadValue::GoSyntax(json_string_list(&cfg.nameservers)),
            format!("must not have more than {MAX_DNS_NAMESERVERS} nameservers"),
        ));
    }
    for (i, ns) in cfg.nameservers.iter().enumerate() {
        errs.append(invalid_each(&np.index(i), ns, is_valid_ip(ns)));
    }
    let sp = path.child("searches");
    if cfg.searches.len() > MAX_DNS_SEARCH_PATHS {
        errs.push(FieldError::invalid(
            &sp,
            BadValue::GoSyntax(json_string_list(&cfg.searches)),
            format!("must not have more than {MAX_DNS_SEARCH_PATHS} search paths"),
        ));
    }
    if cfg.searches.join(" ").len() > MAX_DNS_SEARCH_LIST_CHARS {
        errs.push(FieldError::invalid(
            &sp,
            BadValue::GoSyntax(json_string_list(&cfg.searches)),
            format!(
                "must not have more than {MAX_DNS_SEARCH_LIST_CHARS} characters (including spaces) in the search list"
            ),
        ));
    }
    for (i, o) in cfg.options.iter().enumerate() {
        if o.name.is_empty() {
            errs.push(FieldError::required(
                &path.child("options").index(i),
                "must not be empty",
            ));
        }
    }
    errs
}

/// `ValidateNodeSelectorRequirement`: `In` / `NotIn` need values,
/// `Exists` / `DoesNotExist` forbid them, `Gt` / `Lt` take exactly one;
/// any other operator is `Invalid`. The key is a qualified label name;
/// values are checked as label values only when `check_values`
/// (`!AllowInvalidLabelValueInRequiredNodeAffinity`).
///
/// Upstream does not parse the single `Gt` / `Lt` value here: a
/// non-integer value is accepted and simply never matches at scheduling
/// time (`nodeaffinity`'s `strconv.ParseInt`).
fn validate_node_selector_requirement(
    rq: &NodeSelectorRequirement,
    check_values: bool,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let vp = path.child("values");
    match rq.operator.as_str() {
        "In" | "NotIn" if rq.values.is_empty() => errs.push(FieldError::required(
            &vp,
            "must be specified when `operator` is 'In' or 'NotIn'",
        )),
        "Exists" | "DoesNotExist" if !rq.values.is_empty() => errs.push(FieldError::forbidden(
            &vp,
            "may not be specified when `operator` is 'Exists' or 'DoesNotExist'",
        )),
        "Gt" | "Lt" if rq.values.len() != 1 => errs.push(FieldError::required(
            &vp,
            "must be specified single value when `operator` is 'Lt' or 'Gt'",
        )),
        "In" | "NotIn" | "Exists" | "DoesNotExist" | "Gt" | "Lt" => {}
        other => errs.push(FieldError::invalid(
            &path.child("operator"),
            other,
            "not a valid selector operator",
        )),
    }
    errs.append(validate_label_name(&rq.key, &path.child("key")));
    if check_values {
        for (i, v) in rq.values.iter().enumerate() {
            errs.append(invalid_each(&vp.index(i), v, is_valid_label_value(v)));
        }
    }
    errs
}

/// `ValidateNodeFieldSelectorRequirement`: only `In` / `NotIn` with
/// exactly one value, and only the `metadata.name` key (whose values must
/// be node names).
fn validate_node_field_selector_requirement(
    rq: &NodeSelectorRequirement,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let vp = path.child("values");
    match rq.operator.as_str() {
        "In" | "NotIn" => {
            if rq.values.len() != 1 {
                errs.push(FieldError::required(
                    &vp,
                    "must be only one value when `operator` is 'In' or 'NotIn' for node field selector",
                ));
            }
        }
        other => errs.push(FieldError::invalid(
            &path.child("operator"),
            other,
            "not a valid selector operator",
        )),
    }
    if rq.key == "metadata.name" {
        for (i, v) in rq.values.iter().enumerate() {
            errs.append(invalid_each(
                &vp.index(i),
                v,
                name_is_dns_subdomain(v, false),
            ));
        }
    } else {
        errs.push(FieldError::invalid(
            &path.child("key"),
            &rq.key,
            "not a valid field selector key",
        ));
    }
    errs
}

/// `ValidateNodeSelectorTerm`.
fn validate_node_selector_term(
    term: &NodeSelectorTerm,
    check_values: bool,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let ep = path.child("matchExpressions");
    for (j, rq) in term.match_expressions.iter().enumerate() {
        errs.append(validate_node_selector_requirement(
            rq,
            check_values,
            &ep.index(j),
        ));
    }
    let fp = path.child("matchFields");
    for (j, rq) in term.match_fields.iter().enumerate() {
        errs.append(validate_node_field_selector_requirement(rq, &fp.index(j)));
    }
    errs
}

/// `ValidateNodeSelector`: at least one term, each valid. `check_values` is
/// the negation of upstream's `allowInvalidLabelValueInRequiredNodeAffinity`.
#[must_use]
pub fn validate_node_selector(
    ns: &NodeSelector,
    check_values: bool,
    path: &FieldPath,
) -> ErrorList {
    let tp = path.child("nodeSelectorTerms");
    let terms = ns.node_selector_terms.as_deref().unwrap_or_default();
    if terms.is_empty() {
        return FieldError::required(&tp, "must have at least one node selector term").into();
    }
    let mut errs = ErrorList::new();
    for (i, t) in terms.iter().enumerate() {
        errs.append(validate_node_selector_term(t, check_values, &tp.index(i)));
    }
    errs
}

/// `ValidatePreferredSchedulingTerms`: `weight` in `1..=100`; label values
/// in a preference are never checked (it may still match a single node).
fn validate_preferred_scheduling_terms(
    terms: &[PreferredSchedulingTerm],
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, t) in terms.iter().enumerate() {
        let ip = path.index(i);
        if !(1..=100).contains(&t.weight) {
            errs.push(FieldError::invalid(
                &ip.child("weight"),
                i64::from(t.weight),
                "must be in the range 1-100",
            ));
        }
        errs.append(validate_node_selector_term(
            &t.preference,
            false,
            &ip.child("preference"),
        ));
    }
    errs
}

/// `validateAffinity`'s `nodeAffinity` arm (`validateNodeAffinity`):
/// required terms and preferred scheduling terms.
///
/// Required label values are checked unless
/// `opts.AllowInvalidLabelValueInRequiredNodeAffinity` (set only on update
/// when the *old* pod already held an invalid required label value).
/// Because [`validate_pod_update`] validates the full new spec,
/// node-affinity additions to a scheduling-gated pod are checked here too.
fn validate_node_affinity(
    spec: &PodSpec,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(na) = spec
        .affinity
        .as_deref()
        .and_then(|a| a.node_affinity.as_deref())
    else {
        return errs;
    };
    let np = path.child("affinity").child("nodeAffinity");
    if let Some(req) = na
        .required_during_scheduling_ignored_during_execution
        .as_deref()
    {
        errs.append(validate_node_selector(
            req,
            !opts.allow_invalid_label_value_in_required_node_affinity,
            &np.child("requiredDuringSchedulingIgnoredDuringExecution"),
        ));
    }
    if !na
        .preferred_during_scheduling_ignored_during_execution
        .is_empty()
    {
        errs.append(validate_preferred_scheduling_terms(
            &na.preferred_during_scheduling_ignored_during_execution,
            &np.child("preferredDuringSchedulingIgnoredDuringExecution"),
        ));
    }
    errs
}

/// `validateWindowsHostProcessPod`: a container's explicit
/// `windowsOptions.hostProcess` must equal the pod's when both are set;
/// if any container is (explicitly or by inheritance) a HostProcess
/// container then all must be, and `spec.hostNetwork` must be true.
/// Containers are visited like `VisitContainersWithPath` (init, regular,
/// ephemeral). The cluster-policy `AllowPrivileged` switch is on.
fn validate_windows_host_process_pod(spec: &PodSpec, path: &FieldPath) -> ErrorList {
    fn host_process(sc: Option<&SecurityContext>) -> Option<bool> {
        sc.and_then(|s| s.windows_options.as_deref())
            .and_then(|w| w.host_process)
    }
    let mut errs = ErrorList::new();
    let pod_hp = spec
        .security_context
        .as_deref()
        .and_then(|s| s.windows_options.as_deref())
        .and_then(|w| w.host_process);
    let init = spec
        .init_containers
        .iter()
        .map(|c| c.security_context.as_deref());
    let regular = spec
        .containers
        .iter()
        .flatten()
        .map(|c| c.security_context.as_deref());
    let ephemeral = spec
        .ephemeral_containers
        .iter()
        .map(|c| c.ephemeral_container_common.security_context.as_deref());
    let groups = [
        ("initContainers", init.collect::<Vec<_>>()),
        ("containers", regular.collect()),
        ("ephemeralContainers", ephemeral.collect()),
    ];
    let (mut count, mut hp_count) = (0_usize, 0_usize);
    for (field, scs) in &groups {
        for (i, sc) in scs.iter().enumerate() {
            count += 1;
            let c_hp = host_process(*sc);
            if let (Some(p), Some(c)) = (pod_hp, c_hp) {
                if p != c {
                    errs.push(FieldError::invalid(
                        &path
                            .child(field)
                            .index(i)
                            .child("securityContext")
                            .child("windowsOptions")
                            .child("hostProcess"),
                        c,
                        format!(
                            "pod hostProcess value must be identical if both are specified, was {p}"
                        ),
                    ));
                }
            }
            if c_hp.or(pod_hp) == Some(true) {
                hp_count += 1;
            }
        }
    }
    if hp_count > 0 {
        if hp_count != count {
            errs.push(FieldError::invalid(
                path,
                "",
                "If pod contains any hostProcess containers then all containers must be HostProcess containers",
            ));
        }
        if !spec.host_network {
            errs.push(FieldError::invalid(
                &path.child("hostNetwork"),
                false,
                "hostNetwork must be true if pod contains any hostProcess containers",
            ));
        }
    }
    errs
}

/// `validateReadinessGates` + `validateSchedulingGates`.
fn validate_gates(spec: &PodSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let rp = path.child("readinessGates");
    for (i, g) in spec.readiness_gates.iter().enumerate() {
        errs.append(validate_qualified_name(
            &g.condition_type,
            &rp.index(i).child("conditionType"),
        ));
    }
    let gp = path.child("schedulingGates");
    let mut seen = BTreeSet::new();
    for (i, g) in spec.scheduling_gates.iter().enumerate() {
        errs.append(validate_qualified_name(&g.name, &gp.index(i)));
        if !seen.insert(g.name.as_str()) {
            errs.push(FieldError::duplicate(&gp.index(i), &g.name));
        }
    }
    errs
}

/// Scalar `PodSpec` fields (`serviceAccountName` .. `preemptionPolicy`).
fn validate_pod_spec_scalars(spec: &PodSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if !spec.service_account_name.is_empty() {
        let n = &spec.service_account_name;
        errs.append(invalid_each(
            &path.child("serviceAccountName"),
            n,
            name_is_dns_subdomain(n, false),
        ));
    }
    if spec.service_account != spec.service_account_name {
        errs.push(FieldError::invalid(
            &path.child("deprecatedServiceAccount"),
            &spec.service_account,
            format!(
                "must be the same as serviceAccountName: {:?}",
                spec.service_account_name
            ),
        ));
    }
    if !spec.node_name.is_empty() {
        let n = &spec.node_name;
        errs.append(invalid_each(
            &path.child("nodeName"),
            n,
            is_dns1123_subdomain(n),
        ));
    }
    if let Some(v) = spec.active_deadline_seconds {
        if !(1..=MAX_INT32).contains(&v) {
            errs.push(FieldError::invalid(
                &path.child("activeDeadlineSeconds"),
                v,
                inclusive_range_error(1, MAX_INT32),
            ));
        }
    }
    if !spec.hostname.is_empty() {
        errs.append(validate_dns1123_label(
            &spec.hostname,
            &path.child("hostname"),
        ));
    }
    if !spec.subdomain.is_empty() {
        errs.append(validate_dns1123_label(
            &spec.subdomain,
            &path.child("subdomain"),
        ));
    }
    if !spec.tolerations.is_empty() {
        errs.append(validate_tolerations(
            &spec.tolerations,
            &path.child("tolerations"),
        ));
    }
    if !spec.priority_class_name.is_empty() {
        let n = &spec.priority_class_name;
        errs.append(invalid_each(
            &path.child("priorityClassName"),
            n,
            name_is_dns_subdomain(n, false),
        ));
    }
    if let Some(p) = spec.preemption_policy.as_deref() {
        let pp = path.child("preemptionPolicy");
        match p {
            "PreemptLowerPriority" | "Never" => {}
            "" => errs.push(FieldError::required(&pp, "")),
            other => errs.push(FieldError::not_supported(
                &pp,
                other,
                &["PreemptLowerPriority", "Never"],
            )),
        }
    }
    errs
}

/// `supportedScheduleActions` (sorted, `pkg/apis/core/validation/validation.go:9169`).
const SUPPORTED_SCHEDULE_ACTIONS: [&str; 2] = ["DoNotSchedule", "ScheduleAnyway"];
/// `supportedPodTopologySpreadNodePolicies` (sorted, `pkg/apis/core/validation/validation.go:9276`).
const SUPPORTED_NODE_INCLUSION_POLICIES: [&str; 2] = ["Honor", "Ignore"];

/// `validateNodeInclusionPolicy` (`pkg/apis/core/validation/validation.go:9280`).
fn validate_node_inclusion_policy(policy: Option<&str>, path: &FieldPath) -> ErrorList {
    let Some(p) = policy else {
        return ErrorList::new();
    };
    if !SUPPORTED_NODE_INCLUSION_POLICIES.contains(&p) {
        return FieldError::not_supported(path, p, &SUPPORTED_NODE_INCLUSION_POLICIES).into();
    }
    ErrorList::new()
}

/// `validateLabelKeys` (`pkg/apis/core/validation/validation.go:9375`).
fn validate_label_keys(
    label_keys: &[String],
    label_selector: Option<&LabelSelector>,
    path: &FieldPath,
) -> ErrorList {
    if label_keys.is_empty() {
        return ErrorList::new();
    }
    if label_selector.is_none() {
        return FieldError::forbidden(path, "must not be specified when labelSelector is not set")
            .into();
    }
    let mut errs = ErrorList::new();
    for (i, key) in label_keys.iter().enumerate() {
        errs.append(validate_label_name(key, &path.index(i)));
    }
    errs
}

/// `ValidateMatchLabelKeysAndMismatchLabelKeys` (`pkg/apis/core/validation/validation.go:9295`).
/// Both `MatchLabelKeysInPodTopologySpread` and
/// `MatchLabelKeysInPodTopologySpreadSelectorMerge` are beta/on in v1.37.3.
fn validate_match_label_keys(
    match_label_keys: &[String],
    label_selector: Option<&LabelSelector>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = validate_label_keys(
        match_label_keys,
        label_selector,
        &path.child("matchLabelKeys"),
    );
    if let Some(sel) = label_selector {
        let mut key_indices = BTreeMap::new();
        for (i, key) in match_label_keys.iter().enumerate() {
            key_indices.insert(key.as_str(), i);
        }
        let mut selector_keys = BTreeSet::new();
        if let Some(ml) = sel.match_labels.as_ref() {
            for key in ml.keys() {
                selector_keys.insert(key.as_str());
            }
        }
        for expr in &sel.match_expressions {
            let key = expr.key.as_str();
            if let Some(&i) = key_indices.get(key) {
                if selector_keys.contains(key) {
                    errs.push(FieldError::invalid(
                        &path.index(i),
                        key,
                        "exists in both matchLabelKeys and labelSelector",
                    ));
                }
            }
            selector_keys.insert(key);
        }
    }
    errs
}

/// `ValidateMatchLabelKeysInTopologySpread` (`pkg/apis/core/validation/validation.go:9344`):
/// legacy validation used on update when the old pod/template violated
/// preferred `ValidateMatchLabelKeysAndMismatchLabelKeys`.
fn validate_match_label_keys_in_topology_spread(
    match_label_keys: &[String],
    label_selector: Option<&LabelSelector>,
    path: &FieldPath,
) -> ErrorList {
    if match_label_keys.is_empty() {
        return ErrorList::new();
    }
    let mut errs = ErrorList::new();
    let mut selector_keys = BTreeSet::new();
    if let Some(sel) = label_selector {
        if let Some(ml) = sel.match_labels.as_ref() {
            for key in ml.keys() {
                selector_keys.insert(key.as_str());
            }
        }
        for expr in &sel.match_expressions {
            selector_keys.insert(expr.key.as_str());
        }
    } else {
        errs.push(FieldError::forbidden(
            path,
            "must not be specified when labelSelector is not set",
        ));
    }
    for (i, key) in match_label_keys.iter().enumerate() {
        errs.append(validate_label_name(key, &path.index(i)));
        if selector_keys.contains(key.as_str()) {
            errs.push(FieldError::invalid(
                &path.index(i),
                key,
                "exists in both matchLabelKeys and labelSelector",
            ));
        }
    }
    errs
}

/// `validateTopologySpreadConstraints` (`pkg/apis/core/validation/validation.go:9173`).
fn validate_topology_spread_constraints(
    constraints: &[TopologySpreadConstraint],
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, c) in constraints.iter().enumerate() {
        let sp = path.index(i);
        errs.append(validate_positive_field(
            i64::from(c.max_skew),
            &sp.child("maxSkew"),
        ));
        if c.topology_key.is_empty() {
            errs.push(FieldError::required(
                &sp.child("topologyKey"),
                "can not be empty",
            ));
        }
        if !SUPPORTED_SCHEDULE_ACTIONS.contains(&c.when_unsatisfiable.as_str()) {
            errs.push(FieldError::not_supported(
                &sp.child("whenUnsatisfiable"),
                &c.when_unsatisfiable,
                &SUPPORTED_SCHEDULE_ACTIONS,
            ));
        }
        // `ValidateSpreadConstraintNotRepeat` (`validation.go:9265`).
        if constraints
            .get(i + 1..)
            .unwrap_or_default()
            .iter()
            .any(|r| {
                r.topology_key == c.topology_key && r.when_unsatisfiable == c.when_unsatisfiable
            })
        {
            errs.push(FieldError::duplicate(
                &sp.child("{topologyKey, whenUnsatisfiable}"),
                format!("{{{}, {}}}", c.topology_key, c.when_unsatisfiable),
            ));
        }
        // `validateMinDomains` (`validation.go:9234`).
        if let Some(md) = c.min_domains {
            let mp = sp.child("minDomains");
            errs.append(validate_positive_field(i64::from(md), &mp));
            if c.when_unsatisfiable != "DoNotSchedule" {
                errs.push(FieldError::invalid(
                    &mp,
                    i64::from(md),
                    format!(
                        "can only use minDomains if whenUnsatisfiable=DoNotSchedule, not {}",
                        c.when_unsatisfiable
                    ),
                ));
            }
        }
        errs.append(validate_node_inclusion_policy(
            c.node_affinity_policy.as_deref(),
            &sp.child("nodeAffinityPolicy"),
        ));
        errs.append(validate_node_inclusion_policy(
            c.node_taints_policy.as_deref(),
            &sp.child("nodeTaintsPolicy"),
        ));
        // `validation.go:9202-9224`: `MatchLabelKeysInPodTopologySpread` and
        // `MatchLabelKeysInPodTopologySpreadSelectorMerge` are both beta/on in
        // v1.37.3, so updates fall back to legacy validation only when the old
        // pod/template failed preferred validation.
        if opts.old_pod_violates_match_label_keys_validation {
            errs.append(validate_match_label_keys_in_topology_spread(
                &c.match_label_keys,
                c.label_selector.as_deref(),
                &sp.child("matchLabelKeys"),
            ));
        } else {
            errs.append(validate_match_label_keys(
                &c.match_label_keys,
                c.label_selector.as_deref(),
                &sp,
            ));
        }
        if !opts.allow_invalid_topology_spread_constraint_label_selector {
            errs.append(validate_label_selector(
                c.label_selector.as_deref(),
                &sp.child("labelSelector"),
            ));
        }
    }
    errs
}

/// Parses a dotted-quad IPv4 string allowing leading zeros in each decimal
/// octet, returning the normalized 4 octets (`netutils.ParseIPSloppy` for IPv4).
fn parse_sloppy_ipv4_octets(value: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in value.split('.') {
        let slot = octets.get_mut(count)?;
        count += 1;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let stripped = part.trim_start_matches('0');
        let norm = if stripped.is_empty() { "0" } else { stripped };
        *slot = norm.parse::<u8>().ok()?;
    }
    (count == 4).then_some(octets)
}

/// Checks whether `value` parses as an IPv4 or IPv4-embedded IPv6 address once
/// leading zeros are stripped from the dotted-quad IPv4 octets
/// (`netutils.ParseIPSloppy`).
fn is_sloppy_ip(value: &str) -> bool {
    if !value.contains('.') {
        return false;
    }
    match value.rsplit_once(':') {
        None => parse_sloppy_ipv4_octets(value).is_some(),
        Some((prefix, v4)) => {
            let Some([a, b, c, d]) = parse_sloppy_ipv4_octets(v4) else {
                return false;
            };
            let normalized = format!("{prefix}:{a}.{b}.{c}.{d}");
            normalized.parse::<std::net::Ipv6Addr>().is_ok()
        }
    }
}

/// `IsValidIPForLegacyField` (`pkg/apis/core/validation/validation.go:10040`,
/// `staging/src/k8s.io/apimachinery/pkg/util/validation/ip.go:30-87`) with
/// `StrictIPCIDRValidation` enabled (beta/on in v1.37.3).
fn validate_ip_for_legacy_field(value: &str, path: &FieldPath) -> ErrorList {
    use std::net::IpAddr;
    match value.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some() => {
            FieldError::invalid(path, value, "must not be an IPv4-mapped IPv6 address").into()
        }
        Ok(_) => ErrorList::new(),
        Err(_) if is_sloppy_ip(value) => {
            FieldError::invalid(path, value, "must not have leading 0s").into()
        }
        Err(_) => FieldError::invalid(
            path,
            value,
            "must be a valid IP address, (e.g. 10.9.8.7 or 2001:db8::ffff)",
        )
        .into(),
    }
}

/// `ValidateHostAliases` (`pkg/apis/core/validation/validation.go:4459`).
fn validate_host_aliases(host_aliases: &[HostAlias], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, ha) in host_aliases.iter().enumerate() {
        let ip = path.index(i);
        errs.append(validate_ip_for_legacy_field(&ha.ip, &ip.child("ip")));
        let hp = ip.child("hostnames");
        for (j, hostname) in ha.hostnames.iter().enumerate() {
            errs.append(invalid_each(
                &hp.index(j),
                hostname,
                is_dns1123_subdomain(hostname),
            ));
        }
    }
    errs
}

/// Visits every container's `securityContext` in `podshelper.VisitContainersWithPath`
/// order (`initContainers`, `containers`, `ephemeralContainers`).
fn visit_container_security_contexts(
    spec: &PodSpec,
    path: &FieldPath,
    mut f: impl FnMut(Option<&SecurityContext>, FieldPath),
) {
    let init_p = path.child("initContainers");
    for (i, c) in spec.init_containers.iter().enumerate() {
        f(c.security_context.as_deref(), init_p.index(i));
    }
    let ctr_p = path.child("containers");
    for (i, c) in spec.containers.iter().flatten().enumerate() {
        f(c.security_context.as_deref(), ctr_p.index(i));
    }
    let eph_p = path.child("ephemeralContainers");
    for (i, c) in spec.ephemeral_containers.iter().enumerate() {
        f(
            c.ephemeral_container_common.security_context.as_deref(),
            eph_p.index(i),
        );
    }
}

/// `validOS` (sorted, `pkg/apis/core/validation/validation.go:125`).
const VALID_OS: [&str; 2] = ["linux", "windows"];

/// `validateOS` (`pkg/apis/core/validation/validation.go:9025`).
fn validate_os(os: &PodOS, path: &FieldPath) -> ErrorList {
    if os.name.is_empty() {
        return FieldError::required(&path.child("name"), "").into();
    }
    if !VALID_OS.contains(&os.name.as_str()) {
        return FieldError::not_supported(path, &os.name, &VALID_OS).into();
    }
    ErrorList::new()
}

/// `validateLinux` (`pkg/apis/core/validation/validation.go:5002`).
fn validate_linux(spec: &PodSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let msg = "windows options cannot be set for a linux pod";
    if spec
        .security_context
        .as_deref()
        .is_some_and(|sc| sc.windows_options.is_some())
    {
        errs.push(FieldError::forbidden(
            &path.child("securityContext").child("windowsOptions"),
            msg,
        ));
    }
    visit_container_security_contexts(spec, path, |sc, c_path| {
        if sc.is_some_and(|s| s.windows_options.is_some()) {
            errs.push(FieldError::forbidden(
                &c_path.child("securityContext").child("windowsOptions"),
                msg,
            ));
        }
    });
    errs
}

/// `validateWindows` (`pkg/apis/core/validation/validation.go:5019`).
fn validate_windows(spec: &PodSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let msg = "cannot be set for a windows pod";
    if let Some(sc) = spec.security_context.as_deref() {
        let scp = path.child("securityContext");
        let pod_fields = [
            ("appArmorProfile", sc.app_armor_profile.is_some()),
            ("seLinuxOptions", sc.se_linux_options.is_some()),
            ("seccompProfile", sc.seccomp_profile.is_some()),
            ("fsGroup", sc.fs_group.is_some()),
            ("fsGroupChangePolicy", sc.fs_group_change_policy.is_some()),
            ("sysctls", !sc.sysctls.is_empty()),
            ("runAsUser", sc.run_as_user.is_some()),
            ("runAsGroup", sc.run_as_group.is_some()),
            // `validation.go:5048`: `securityContext.SupplementalGroups != nil`
            // rejects present-but-empty `[]` as well as non-empty lists.
            ("supplementalGroups", sc.supplemental_groups.is_some()),
            (
                "supplementalGroupsPolicy",
                sc.supplemental_groups_policy.is_some(),
            ),
            ("seLinuxChangePolicy", sc.se_linux_change_policy.is_some()),
        ];
        for (field, present) in pod_fields {
            if present {
                errs.push(FieldError::forbidden(&scp.child(field), msg));
            }
        }
    }
    let spec_fields = [
        ("hostUsers", spec.host_users.is_some()),
        ("hostPID", spec.host_pid),
        ("hostIPC", spec.host_ipc),
        (
            "shareProcessNamespace",
            spec.share_process_namespace.is_some(),
        ),
    ];
    for (field, present) in spec_fields {
        if present {
            errs.push(FieldError::forbidden(&path.child(field), msg));
        }
    }
    visit_container_security_contexts(spec, path, |sc, c_path| {
        let Some(sc) = sc else {
            return;
        };
        let scp = c_path.child("securityContext");
        let ctr_fields = [
            ("appArmorProfile", sc.app_armor_profile.is_some()),
            ("seLinuxOptions", sc.se_linux_options.is_some()),
            ("seccompProfile", sc.seccomp_profile.is_some()),
            ("capabilities", sc.capabilities.is_some()),
            (
                "readOnlyRootFilesystem",
                sc.read_only_root_filesystem.is_some(),
            ),
            ("privileged", sc.privileged.is_some()),
            (
                "allowPrivilegeEscalation",
                sc.allow_privilege_escalation.is_some(),
            ),
            ("procMount", sc.proc_mount.is_some()),
            ("runAsUser", sc.run_as_user.is_some()),
            ("runAsGroup", sc.run_as_group.is_some()),
        ];
        for (field, present) in ctr_fields {
            if present {
                errs.push(FieldError::forbidden(&scp.child(field), msg));
            }
        }
    });
    errs
}

/// Most bytes `spec.hostnameOverride` may hold (upstream
/// `validatePodHostName`: 64, the kernel's UTS hostname limit plus NUL).
const HOSTNAME_OVERRIDE_MAX_LEN: i64 = 64;

/// `validatePodHostName` (`pkg/apis/core/validation/validation.go`, the
/// `HostnameOverride` feature, GA and locked on in v1.37): a
/// `spec.hostnameOverride` may not be combined with `setHostnameAsFQDN:
/// true` or `hostNetwork: true`, is at most 64 bytes and must be an RFC 1123
/// DNS subdomain.
#[must_use]
pub fn validate_pod_host_name(spec: &PodSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(name) = spec.hostname_override.as_deref() else {
        return errs;
    };
    let p = path.child("hostnameOverride");
    if spec.set_hostname_as_fqdn == Some(true) {
        errs.push(FieldError::forbidden(
            &p,
            "may not be specified when setHostnameAsFQDN is true",
        ));
    }
    if spec.host_network {
        errs.push(FieldError::forbidden(
            &p,
            "may not be specified when hostNetwork is true",
        ));
    }
    if i64::try_from(name.len()).unwrap_or(i64::MAX) > HOSTNAME_OVERRIDE_MAX_LEN {
        errs.push(FieldError::too_long(&p, HOSTNAME_OVERRIDE_MAX_LEN));
    }
    errs.append(invalid_each(&p, name, is_dns1123_subdomain(name)));
    errs
}

/// `validateHostUsers` (`pkg/apis/core/validation/validation.go:4040`).
/// Note upstream's exact field-path casing (`hostNetwork`, `HostPID`, `HostIPC`,
/// `<container>.volumeDevices`).
#[must_use]
pub fn validate_host_users(
    spec: &PodSpec,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if spec.host_users != Some(false) {
        return errs;
    }
    let msg = "when `hostUsers` is false";
    if !opts.allow_user_namespaces_host_network_support && spec.host_network {
        errs.push(FieldError::forbidden(&path.child("hostNetwork"), msg));
    }
    if spec.host_pid {
        errs.push(FieldError::forbidden(&path.child("HostPID"), msg));
    }
    if spec.host_ipc {
        errs.push(FieldError::forbidden(&path.child("HostIPC"), msg));
    }
    if !opts.allow_user_namespaces_with_volume_devices {
        let init_p = path.child("initContainers");
        for (i, c) in spec.init_containers.iter().enumerate() {
            if !c.volume_devices.is_empty() {
                errs.push(FieldError::forbidden(
                    &init_p.index(i).child("volumeDevices"),
                    msg,
                ));
            }
        }
        let ctr_p = path.child("containers");
        for (i, c) in spec.containers.iter().flatten().enumerate() {
            if !c.volume_devices.is_empty() {
                errs.push(FieldError::forbidden(
                    &ctr_p.index(i).child("volumeDevices"),
                    msg,
                ));
            }
        }
        let eph_p = path.child("ephemeralContainers");
        for (i, c) in spec.ephemeral_containers.iter().enumerate() {
            if !c.ephemeral_container_common.volume_devices.is_empty() {
                errs.push(FieldError::forbidden(
                    &eph_p.index(i).child("volumeDevices"),
                    msg,
                ));
            }
        }
    }
    errs
}

/// `validateFileKeyRefVolumes` (`pkg/apis/core/validation/validation.go:4082-4117`):
/// every `env[*].valueFrom.fileKeyRef.volumeName` across `initContainers`,
/// `containers`, and `ephemeralContainers` must name an existing `emptyDir`
/// volume in `spec.volumes`.
fn validate_file_key_ref_volumes(spec: &PodSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut volume_sources: BTreeMap<&str, &VolumeSource> = BTreeMap::new();
    for v in &spec.volumes {
        volume_sources.insert(v.name.as_str(), &v.volume_source);
    }
    let mut check_envs = |env: &[EnvVar], c_path: FieldPath| {
        let env_path = c_path.child("env");
        for (j, e) in env.iter().enumerate() {
            let Some(fkr) = e
                .value_from
                .as_deref()
                .and_then(|v| v.file_key_ref.as_deref())
            else {
                continue;
            };
            let vol_path = env_path
                .index(j)
                .child("valueFrom")
                .child("fileKeyRef")
                .child("volumeName");
            match volume_sources.get(fkr.volume_name.as_str()) {
                None => errs.push(FieldError::not_found(&vol_path, &fkr.volume_name)),
                Some(src) if src.empty_dir.is_none() => errs.push(FieldError::invalid(
                    &vol_path,
                    &fkr.volume_name,
                    "referenced volume must be of type emptyDir",
                )),
                Some(_) => {}
            }
        }
    };
    let init_p = path.child("initContainers");
    for (i, c) in spec.init_containers.iter().enumerate() {
        check_envs(&c.env, init_p.index(i));
    }
    let ctr_p = path.child("containers");
    for (i, c) in spec.containers.iter().flatten().enumerate() {
        check_envs(&c.env, ctr_p.index(i));
    }
    let eph_p = path.child("ephemeralContainers");
    for (i, c) in spec.ephemeral_containers.iter().enumerate() {
        check_envs(&c.ephemeral_container_common.env, eph_p.index(i));
    }
    errs
}

/// `ValidatePodSpec` for a `Pod` ([`PodValidationOptions::POD`]).
#[must_use]
pub fn validate_pod_spec(spec: &PodSpec, path: &FieldPath) -> ErrorList {
    validate_pod_spec_with_options(spec, PodValidationOptions::POD, path)
}

/// `ValidatePodSpec(spec, path, opts)` (`pkg/apis/core/validation/validation.go:4777`).
#[must_use]
pub fn validate_pod_spec_with_options(
    spec: &PodSpec,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if spec.termination_grace_period_seconds.is_none() {
        errs.push(FieldError::required(
            &path.child("terminationGracePeriodSeconds"),
            "",
        ));
    }
    let host_users = spec.host_users.unwrap_or(true);
    let (vols, verrs) = validate_volumes(&spec.volumes, &path.child("volumes"));
    errs.append(verrs);
    let pod_claim_names: BTreeSet<&str> = spec
        .resource_claims
        .iter()
        .map(|c| c.name.as_str())
        .filter(|n| !n.is_empty())
        .collect();
    let containers = spec.containers.as_deref().unwrap_or_default();
    errs.append(validate_containers_impl(
        containers,
        &vols,
        &pod_claim_names,
        &spec.restart_policy,
        host_users,
        opts,
        &path.child("containers"),
    ));
    errs.append(validate_init_containers(
        &spec.init_containers,
        containers,
        &vols,
        &pod_claim_names,
        &spec.restart_policy,
        host_users,
        opts,
        &path.child("initContainers"),
    ));
    errs.append(validate_ephemeral_containers(
        &spec.ephemeral_containers,
        containers,
        &spec.init_containers,
        &vols,
        &pod_claim_names,
        &spec.restart_policy,
        host_users,
        opts,
        &path.child("ephemeralContainers"),
    ));
    errs.append(validate_pod_resources(spec, opts, path));
    errs.append(validate_host_network(spec, opts, path));
    errs.append(validate_restart_policy(
        &spec.restart_policy,
        &path.child("restartPolicy"),
    ));
    errs.append(validate_dns_policy(
        &spec.dns_policy,
        &path.child("dnsPolicy"),
    ));
    errs.append(validate_labels(
        spec.node_selector.as_ref(),
        &path.child("nodeSelector"),
    ));
    errs.append(validate_pod_security_context(
        spec,
        &path.child("securityContext"),
    ));
    if spec.share_process_namespace == Some(true) && spec.host_pid {
        errs.push(FieldError::invalid(
            &path.child("shareProcessNamespace"),
            true,
            "ShareProcessNamespace and HostPID cannot both be enabled",
        ));
    }
    for (i, s) in spec.image_pull_secrets.iter().enumerate() {
        if s.name.is_empty() {
            errs.push(FieldError::required(
                &path.child("imagePullSecrets").index(i).child("name"),
                "",
            ));
        }
    }
    errs.append(validate_node_affinity(spec, opts, path));
    errs.append(validate_pod_dns_config(
        spec.dns_config.as_deref(),
        &spec.dns_policy,
        &path.child("dnsConfig"),
    ));
    errs.append(validate_gates(spec, path));
    errs.append(validate_topology_spread_constraints(
        &spec.topology_spread_constraints,
        opts,
        &path.child("topologySpreadConstraints"),
    ));
    errs.append(validate_windows_host_process_pod(spec, path));
    errs.append(validate_host_users(spec, opts, path));
    errs.append(validate_pod_host_name(spec, path));
    errs.append(validate_pod_spec_scalars(spec, path));
    if !spec.host_aliases.is_empty() {
        errs.append(validate_host_aliases(
            &spec.host_aliases,
            &path.child("hostAliases"),
        ));
    }
    if let Some(os) = spec.os.as_deref() {
        let os_errs = validate_os(os, &path.child("os"));
        if !os_errs.is_empty() {
            errs.append(os_errs);
        } else if os.name == "linux" {
            errs.append(validate_linux(spec, path));
        } else if os.name == "windows" {
            errs.append(validate_windows(spec, path));
        }
    }
    errs.append(validate_file_key_ref_volumes(spec, path));
    errs
}

/// `ValidatePodSpecificAnnotations`: a mirror-pod annotation requires
/// `spec.nodeName`, and `controller.kubernetes.io/pod-deletion-cost` is a
/// strict 32-bit integer (unless `opts.allow_invalid_pod_deletion_cost`).
#[must_use]
pub fn validate_pod_specific_annotations_with_options(
    annotations: Option<&BTreeMap<String, String>>,
    spec: &PodSpec,
    path: &FieldPath,
    opts: PodValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(a) = annotations else {
        return errs;
    };
    if let Some(v) = a.get(MIRROR_POD_ANNOTATION_KEY) {
        if spec.node_name.is_empty() {
            errs.push(FieldError::invalid(
                &path.key(MIRROR_POD_ANNOTATION_KEY),
                v,
                "must set spec.nodeName if mirror pod annotation is set",
            ));
        }
    }
    if !opts.allow_invalid_pod_deletion_cost {
        if let Some(v) = a.get(POD_DELETION_COST) {
            if !is_valid_pod_deletion_cost(v) {
                errs.push(FieldError::invalid(
                    &path.key(POD_DELETION_COST),
                    v,
                    "must be a 32bit integer",
                ));
            }
        }
    }
    errs
}

/// `ValidatePodSpecificAnnotations` with strict defaults
/// ([`PodValidationOptions::POD`]).
#[must_use]
pub fn validate_pod_specific_annotations(
    annotations: Option<&BTreeMap<String, String>>,
    spec: &PodSpec,
    path: &FieldPath,
) -> ErrorList {
    validate_pod_specific_annotations_with_options(
        annotations,
        spec,
        path,
        PodValidationOptions::POD,
    )
}

/// `ValidatePodSpecificAnnotationUpdates`: the mirror-pod annotation and
/// the legacy `container.apparmor.security.beta.kubernetes.io/*`
/// annotations can neither be added, removed nor changed by an update.
#[must_use]
pub fn validate_pod_specific_annotation_updates(
    new: &Pod,
    old: &Pod,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let empty = BTreeMap::new();
    let na = new.metadata.annotations.as_ref().unwrap_or(&empty);
    let oa = old.metadata.annotations.as_ref().unwrap_or(&empty);
    for (k, ov) in oa {
        if na.get(k) == Some(ov) {
            continue;
        }
        if k.starts_with(APPARMOR_BETA_CONTAINER_ANNOTATION_PREFIX) {
            errs.push(FieldError::forbidden(
                &path.key(k),
                "may not remove or update AppArmor annotations",
            ));
        }
        if k == MIRROR_POD_ANNOTATION_KEY {
            errs.push(FieldError::forbidden(
                &path.key(k),
                "may not remove or update mirror pod annotation",
            ));
        }
    }
    for k in na.keys().filter(|k| !oa.contains_key(*k)) {
        if k.starts_with(APPARMOR_BETA_CONTAINER_ANNOTATION_PREFIX) {
            errs.push(FieldError::forbidden(
                &path.key(k),
                "may not add AppArmor annotations",
            ));
        }
        if k == MIRROR_POD_ANNOTATION_KEY {
            errs.push(FieldError::forbidden(
                &path.key(k),
                "may not add mirror pod annotation",
            ));
        }
    }
    let opts = PodValidationOptions {
        allow_invalid_pod_deletion_cost: has_invalid_pod_deletion_cost(
            old.metadata.annotations.as_ref(),
        ),
        ..PodValidationOptions::POD
    };
    errs.append(validate_pod_specific_annotations_with_options(
        Some(na),
        &new.spec,
        path,
        opts,
    ));
    errs
}

/// `ValidatePodTemplateSpec` (labels / annotations are reported on
/// `<path>.labels` / `<path>.annotations`, without `metadata`, like
/// upstream) with explicit [`PodValidationOptions`].
#[must_use]
pub fn validate_pod_template_spec_with_options(
    t: &PodTemplateSpec,
    opts: PodValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = validate_labels(t.metadata.labels.as_ref(), &path.child("labels"));
    let ap = path.child("annotations");
    errs.append(validate_annotations(t.metadata.annotations.as_ref(), &ap));
    errs.append(validate_pod_specific_annotations_with_options(
        t.metadata.annotations.as_ref(),
        &t.spec,
        &ap,
        opts,
    ));
    let sp = path.child("spec");
    errs.append(validate_pod_spec_with_options(&t.spec, opts, &sp));
    errs.append(super::validate_seccomp_annotations_and_fields(
        t.metadata.annotations.as_ref(),
        &t.spec,
        &sp,
    ));
    errs.append(
        super::validate_app_armor_annotations_and_fields_match_on_create(
            t.metadata.annotations.as_ref(),
            &t.spec,
            &sp,
        ),
    );
    if !t.spec.ephemeral_containers.is_empty() {
        errs.push(FieldError::forbidden(
            &sp.child("ephemeralContainers"),
            "ephemeral containers not allowed in pod template",
        ));
    }
    errs
}

/// `ValidatePodTemplateSpec` (labels / annotations are reported on
/// `<path>.labels` / `<path>.annotations`, without `metadata`, like
/// upstream) with [`PodValidationOptions::TEMPLATE`]: in particular a
/// `hostNetwork: true` template may leave `hostPort` unset.
#[must_use]
pub fn validate_pod_template_spec(t: &PodTemplateSpec, path: &FieldPath) -> ErrorList {
    validate_pod_template_spec_with_options(t, PodValidationOptions::TEMPLATE, path)
}

/// `ValidatePodTemplate` (`pkg/apis/core/validation/validation.go:6974`).
#[must_use]
pub fn validate_pod_template(pt: &PodTemplate) -> ErrorList {
    let mut errs = validate_object_meta(
        &pt.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_pod_template_spec(
        &pt.template,
        &FieldPath::new("template"),
    ));
    errs
}

/// `ValidatePodTemplateUpdate` (`pkg/apis/core/validation/validation.go:6982`).
#[must_use]
pub fn validate_pod_template_update(new: &PodTemplate, old: &PodTemplate) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let opts = PodValidationOptions::for_pod_template_update(&old.template);
    errs.append(validate_pod_template_spec_with_options(
        &new.template,
        opts,
        &FieldPath::new("template"),
    ));
    errs
}

/// `validateContainersOnlyForPod`: no leading / trailing whitespace in images.
fn validate_images_trimmed(containers: &[Container], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, c) in containers.iter().enumerate() {
        if c.image.trim() != c.image {
            errs.push(FieldError::invalid(
                &path.index(i).child("image"),
                &c.image,
                "must not have leading or trailing whitespace",
            ));
        }
    }
    errs
}

/// `validatePodMetadataAndSpec`.
pub(super) fn validate_pod_metadata_and_spec(pod: &Pod, opts: PodValidationOptions) -> ErrorList {
    let mp = FieldPath::new("metadata");
    let sp = FieldPath::new("spec");
    let mut errs = validate_object_meta(&pod.metadata, true, name_is_dns_subdomain, &mp);
    errs.append(validate_pod_specific_annotations_with_options(
        pod.metadata.annotations.as_ref(),
        &pod.spec,
        &mp.child("annotations"),
        opts,
    ));
    errs.append(validate_pod_spec_with_options(&pod.spec, opts, &sp));
    if pod.spec.service_account_name.is_empty() {
        let vp = sp.child("volumes");
        for (vi, v) in pod.spec.volumes.iter().enumerate() {
            let Some(x) = v.volume_source.projected.as_deref() else {
                continue;
            };
            for (si, src) in x.sources.iter().flatten().enumerate() {
                if src.service_account_token.is_some() {
                    errs.push(FieldError::forbidden(
                        &vp.index(vi)
                            .child("projected")
                            .child("sources")
                            .index(si)
                            .child("serviceAccountToken"),
                        "must not be specified when serviceAccountName is not set",
                    ));
                }
            }
        }
    }
    if let Some(g) = pod.spec.termination_grace_period_seconds {
        errs.append(validate_nonnegative_field(
            g,
            &sp.child("terminationGracePeriodSeconds"),
        ));
    }
    errs.append(validate_images_trimmed(
        pod.spec.containers.as_deref().unwrap_or_default(),
        &sp.child("containers"),
    ));
    errs.append(validate_images_trimmed(
        &pod.spec.init_containers,
        &sp.child("initContainers"),
    ));
    errs
}

/// `ValidatePodCreate`.
#[must_use]
pub fn validate_pod(pod: &Pod) -> ErrorList {
    let mut errs = validate_pod_metadata_and_spec(pod, PodValidationOptions::POD);
    let sp = FieldPath::new("spec");
    if !pod.spec.ephemeral_containers.is_empty() {
        errs.push(FieldError::forbidden(
            &sp.child("ephemeralContainers"),
            "cannot be set on create",
        ));
    }
    if !pod.spec.node_name.is_empty() && !pod.spec.scheduling_gates.is_empty() {
        errs.push(FieldError::forbidden(
            &sp.child("nodeName"),
            "cannot be set until all schedulingGates have been cleared",
        ));
    }
    errs
}

// ---------------------------------------------------------------------------
// Pod update.
// ---------------------------------------------------------------------------

/// The updatable-field list of upstream's generic spec-change message.
const POD_UPDATE_FORBIDDEN: &str = "pod updates may not change fields other than `spec.containers[*].image`,`spec.initContainers[*].image`,`spec.activeDeadlineSeconds`,`spec.tolerations` (only additions to existing tolerations),`spec.terminationGracePeriodSeconds` (allow it to be set to 1 if it was previously negative)";

/// `ValidateContainerUpdates`: same count; images non-empty and trimmed.
/// Returns `true` when validation must stop (containers added / removed).
fn validate_container_updates(
    new: &[Container],
    old: &[Container],
    path: &FieldPath,
    errs: &mut ErrorList,
) -> bool {
    if new.len() != old.len() {
        errs.push(FieldError::forbidden(
            path,
            "pod updates may not add or remove containers",
        ));
        return true;
    }
    for (i, c) in new.iter().enumerate() {
        let ip = path.index(i).child("image");
        if c.image.is_empty() {
            errs.push(FieldError::required(&ip, ""));
        }
        if c.image.trim() != c.image {
            errs.push(FieldError::invalid(
                &ip,
                &c.image,
                "must not have leading or trailing whitespace",
            ));
        }
    }
    false
}

/// `activeDeadlineSeconds` may be set from nil or lowered, never raised or
/// unset. Returns `true` when validation must stop.
fn validate_active_deadline_update(
    new: Option<i64>,
    old: Option<i64>,
    path: &FieldPath,
    errs: &mut ErrorList,
) -> bool {
    let p = path.child("activeDeadlineSeconds");
    match (new, old) {
        (Some(n), _) if !(0..=MAX_INT32).contains(&n) => {
            errs.push(FieldError::invalid(
                &p,
                n,
                inclusive_range_error(0, MAX_INT32),
            ));
            true
        }
        (Some(n), Some(o)) if o < n => {
            errs.push(FieldError::invalid(
                &p,
                n,
                "must be less than or equal to previous value",
            ));
            true
        }
        (None, Some(_)) => {
            errs.push(FieldError::invalid(
                &p,
                BadValue::Null,
                "must not update from a positive integer to nil value",
            ));
            false
        }
        _ => false,
    }
}

/// `validateOnlyAddedTolerations`: every old toleration survives (only its
/// `tolerationSeconds` may change), then the new list is validated.
fn validate_only_added_tolerations(
    new: &[Toleration],
    old: &[Toleration],
    path: &FieldPath,
) -> ErrorList {
    for o in old {
        let found = new.iter().any(|n| eq_ignoring_toleration_seconds(o, n));
        if !found {
            return FieldError::forbidden(
                path,
                "existing toleration can not be modified except its tolerationSeconds",
            )
            .into();
        }
    }
    validate_tolerations(new, path)
}

/// Upstream's `old.DeepCopy()` with `TolerationSeconds` taken from `n`,
/// compared to `n` (`validation.go` `validateOnlyAddedTolerations`), without
/// the copy: every field but `toleration_seconds` must be equal. The
/// exhaustive destructuring makes a new generated `Toleration` field a
/// compile error here instead of a silently skipped comparison.
fn eq_ignoring_toleration_seconds(o: &Toleration, n: &Toleration) -> bool {
    let Toleration {
        key,
        operator,
        value,
        effect,
        toleration_seconds: _,
    } = o;
    *key == n.key && *operator == n.operator && *value == n.value && *effect == n.effect
}

/// Spec with every updatable field reset to `old`'s value.
fn munge_pod_spec(new: &PodSpec, old: &PodSpec) -> PodSpec {
    let mut m = new.clone();
    let olds = old.containers.as_deref().unwrap_or_default();
    for (c, o) in m.containers.iter_mut().flatten().zip(olds) {
        c.image.clone_from(&o.image);
    }
    for (c, o) in m.init_containers.iter_mut().zip(&old.init_containers) {
        c.image.clone_from(&o.image);
    }
    m.active_deadline_seconds = old.active_deadline_seconds;
    m.scheduling_gates.clone_from(&old.scheduling_gates);
    m.tolerations.clone_from(&old.tolerations);
    if old.termination_grace_period_seconds.is_some_and(|g| g < 0)
        && m.termination_grace_period_seconds == Some(1)
    {
        m.termination_grace_period_seconds = old.termination_grace_period_seconds;
    }
    m
}

/// `validateOnlyDeletedSchedulingGates`.
fn validate_only_deleted_scheduling_gates(
    new: &PodSpec,
    old: &PodSpec,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, g) in new.scheduling_gates.iter().enumerate() {
        if !old.scheduling_gates.iter().any(|o| o.name == g.name) {
            errs.push(FieldError::forbidden(
                &path.index(i).child("name"),
                format!(
                    "only deletion is allowed, but found new scheduling gate '{}'",
                    g.name
                ),
            ));
        }
    }
    errs
}

/// `validateNodeSelectorMutation`: a gated pod may only add `nodeSelector`
/// entries.
fn validate_node_selector_mutation(
    new: Option<&BTreeMap<String, String>>,
    old: Option<&BTreeMap<String, String>>,
    path: &FieldPath,
) -> ErrorList {
    let kept = old
        .into_iter()
        .flatten()
        .all(|(k, v)| new.and_then(|n| n.get(k)) == Some(v));
    if kept {
        ErrorList::new()
    } else {
        FieldError::invalid(
            path,
            BadValue::string_map(new),
            "only additions to spec.nodeSelector are allowed (no mutations or deletions)",
        )
        .into()
    }
}

/// `validateNodeSelectorTermHasOnlyAdditions`.
fn node_selector_term_only_additions(new: &NodeSelectorTerm, old: &NodeSelectorTerm) -> bool {
    if old.match_expressions.is_empty()
        && old.match_fields.is_empty()
        && (!new.match_expressions.is_empty() || !new.match_fields.is_empty())
    {
        return false;
    }
    let prefix_kept = |n: &[_], o: &[_]| o.is_empty() || n.get(..o.len()) == Some(o);
    prefix_kept(&new.match_expressions, &old.match_expressions)
        && prefix_kept(&new.match_fields, &old.match_fields)
}

/// `validateNodeAffinityMutation`: a gated pod with required node-selector
/// terms may only append match expressions / fields to existing terms.
fn validate_node_affinity_mutation(
    new: Option<&NodeAffinity>,
    old: Option<&NodeAffinity>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(old_req) = old.and_then(|a| {
        a.required_during_scheduling_ignored_during_execution
            .as_deref()
    }) else {
        return errs;
    };
    let old_terms = old_req.node_selector_terms.as_deref().unwrap_or_default();
    let new_terms = new
        .and_then(|a| {
            a.required_during_scheduling_ignored_during_execution
                .as_deref()
        })
        .and_then(|r| r.node_selector_terms.as_deref())
        .unwrap_or_default();
    let tp = path
        .child("requiredDuringSchedulingIgnoredDuringExecution")
        .child("nodeSelectorTerms");
    if !old_terms.is_empty() && old_terms.len() != new_terms.len() {
        errs.push(FieldError::invalid(
            &tp,
            BadValue::Omitted,
            "no additions/deletions to non-empty NodeSelectorTerms list are allowed",
        ));
        return errs;
    }
    for (i, (n, o)) in new_terms.iter().zip(old_terms).enumerate() {
        if !node_selector_term_only_additions(n, o) {
            errs.push(FieldError::invalid(
                &tp.index(i),
                BadValue::Omitted,
                "only additions are allowed (no mutations or deletions)",
            ));
        }
    }
    errs
}

/// The `podIsGated` block of `ValidatePodUpdate`: while the **old** pod
/// still has scheduling gates, `spec.nodeSelector` may gain entries and
/// `spec.affinity.nodeAffinity` may gain requirements; validated changes
/// are folded back into `munged` so the generic immutability check ignores
/// them.
fn munge_gated_scheduling_constraints(
    munged: &mut PodSpec,
    old: &PodSpec,
    path: &FieldPath,
    errs: &mut ErrorList,
) {
    if !semantic_eq(&munged.node_selector, &old.node_selector) {
        errs.append(validate_node_selector_mutation(
            munged.node_selector.as_ref(),
            old.node_selector.as_ref(),
            &path.child("nodeSelector"),
        ));
        munged.node_selector.clone_from(&old.node_selector);
    }
    let old_na = old
        .affinity
        .as_deref()
        .and_then(|a| a.node_affinity.as_deref());
    let new_na = munged
        .affinity
        .as_deref()
        .and_then(|a| a.node_affinity.as_deref());
    if old_na == new_na {
        return;
    }
    errs.append(validate_node_affinity_mutation(
        new_na,
        old_na,
        &path.child("affinity").child("nodeAffinity"),
    ));
    let old_na = old_na.map(|n| Box::new(n.clone()));
    let only_node_affinity = munged
        .affinity
        .as_deref()
        .is_some_and(|a| a.pod_affinity.is_none() && a.pod_anti_affinity.is_none());
    if munged.affinity.is_none() {
        if old_na.is_some() {
            munged.affinity = Some(Box::new(Affinity {
                node_affinity: old_na,
                ..Affinity::default()
            }));
        }
    } else if old.affinity.is_none() && only_node_affinity {
        munged.affinity = None;
    } else if let Some(a) = munged.affinity.as_deref_mut() {
        a.node_affinity = old_na;
    }
}

/// `ValidatePodUpdate`: metadata update rules, mirror-pod / legacy AppArmor
/// annotation immutability, full validation of the new pod, and spec
/// immutability except for container images, `activeDeadlineSeconds` (set
/// or lower), toleration additions, scheduling-gate removals, a negative
/// grace period clamped to 1 and, while the old pod is scheduling-gated,
/// `nodeSelector` / node-affinity additions. In particular `spec.nodeName`
/// cannot change once bound.
#[must_use]
pub fn validate_pod_update(new: &Pod, old: &Pod) -> ErrorList {
    let mp = FieldPath::new("metadata");
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &mp);
    errs.append(validate_pod_metadata_and_spec(
        new,
        PodValidationOptions::for_pod_update(old),
    ));
    errs.append(validate_pod_specific_annotation_updates(
        new,
        old,
        &mp.child("annotations"),
    ));
    let sp = FieldPath::new("spec");
    let (ns, os) = (&new.spec, &old.spec);
    let (nc, oc) = (
        ns.containers.as_deref().unwrap_or_default(),
        os.containers.as_deref().unwrap_or_default(),
    );
    if validate_container_updates(nc, oc, &sp.child("containers"), &mut errs)
        || validate_container_updates(
            &ns.init_containers,
            &os.init_containers,
            &sp.child("initContainers"),
            &mut errs,
        )
        || validate_active_deadline_update(
            ns.active_deadline_seconds,
            os.active_deadline_seconds,
            &sp,
            &mut errs,
        )
    {
        return errs;
    }
    errs.append(validate_only_added_tolerations(
        &ns.tolerations,
        &os.tolerations,
        &sp.child("tolerations"),
    ));
    errs.append(validate_only_deleted_scheduling_gates(
        ns,
        os,
        &sp.child("schedulingGates"),
    ));
    if semantic_eq(ns, os) {
        return errs;
    }
    let mut munged = munge_pod_spec(ns, os);
    if !os.scheduling_gates.is_empty() {
        munge_gated_scheduling_constraints(&mut munged, os, &sp, &mut errs);
    }
    if !semantic_eq(&munged, os) {
        errs.push(FieldError::forbidden(&sp, POD_UPDATE_FORBIDDEN));
    }
    errs
}

/// Renders a unified-style line diff between `old_ec` and `new_ec` (mirroring
/// upstream `diff.Diff(old, *new)` at `validation.go:6479`).
fn format_ephemeral_container_diff(
    old_ec: &EphemeralContainer,
    new_ec: &EphemeralContainer,
) -> String {
    let old_text = format!("{old_ec:#?}");
    let new_text = format!("{new_ec:#?}");
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();

    let (m, n) = (old_lines.len(), new_lines.len());
    let stride = n + 1;
    let mut dp = vec![0usize; (m + 1) * stride];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            let val = if old_lines.get(i) == new_lines.get(j) {
                dp.get((i + 1) * stride + (j + 1)).copied().unwrap_or(0) + 1
            } else {
                let down = dp.get((i + 1) * stride + j).copied().unwrap_or(0);
                let right = dp.get(i * stride + (j + 1)).copied().unwrap_or(0);
                down.max(right)
            };
            if let Some(cell) = dp.get_mut(i * stride + j) {
                *cell = val;
            }
        }
    }

    let mut ops: Vec<(char, &str)> = Vec::with_capacity(m + n);
    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if let (Some(&ol), Some(&nl)) = (old_lines.get(i), new_lines.get(j)) {
            if ol == nl {
                ops.push((' ', ol));
                i += 1;
                j += 1;
                continue;
            }
        }
        let down = dp.get((i + 1) * stride + j).copied().unwrap_or(0);
        let right = dp.get(i * stride + (j + 1)).copied().unwrap_or(0);
        if down >= right {
            if let Some(&ol) = old_lines.get(i) {
                ops.push(('-', ol));
            }
            i += 1;
        } else {
            if let Some(&nl) = new_lines.get(j) {
                ops.push(('+', nl));
            }
            j += 1;
        }
    }
    while let Some(&ol) = old_lines.get(i) {
        ops.push(('-', ol));
        i += 1;
    }
    while let Some(&nl) = new_lines.get(j) {
        ops.push(('+', nl));
        j += 1;
    }

    // Emit unified hunks with 3 lines of context around changed lines.
    const CONTEXT: usize = 3;
    let mut keep = vec![false; ops.len()];
    for (idx, &(tag, _)) in ops.iter().enumerate() {
        if tag != ' ' {
            let lo = idx.saturating_sub(CONTEXT);
            let hi = (idx + CONTEXT + 1).min(ops.len());
            for slot in keep.get_mut(lo..hi).into_iter().flatten() {
                *slot = true;
            }
        }
    }
    let mut out = String::new();
    let mut in_hunk = false;
    for (idx, &(tag, line)) in ops.iter().enumerate() {
        if keep.get(idx).copied().unwrap_or(false) {
            if !in_hunk {
                out.push_str("@@\n");
                in_hunk = true;
            }
            out.push(tag);
            out.push_str(line);
            out.push('\n');
        } else {
            in_hunk = false;
        }
    }
    out
}

/// `ValidatePodEphemeralContainersUpdate` (`pkg/apis/core/validation/validation.go:6454-6485`):
/// validates metadata/spec/annotations of `new` (with update-compat options
/// derived from `old`), rejects static (mirror) pods, and requires all existing
/// `old.spec.ephemeralContainers` entries to remain present and unchanged.
#[must_use]
pub fn validate_pod_ephemeral_containers_update(new: &Pod, old: &Pod) -> ErrorList {
    let mp = FieldPath::new("metadata");
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &mp);
    errs.append(validate_pod_metadata_and_spec(
        new,
        PodValidationOptions::for_pod_update(old),
    ));
    errs.append(validate_pod_specific_annotation_updates(
        new,
        old,
        &mp.child("annotations"),
    ));
    // Static pods do not support ephemeral containers (`validation.go:6462`).
    if old
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(MIRROR_POD_ANNOTATION_KEY))
    {
        return FieldError::forbidden(
            &FieldPath::new(""),
            "static pods do not support ephemeral containers",
        )
        .into();
    }
    let mut new_index: BTreeMap<&str, &EphemeralContainer> = BTreeMap::new();
    let spec_path = FieldPath::new("spec").child("ephemeralContainers");
    for ec in &new.spec.ephemeral_containers {
        new_index.insert(ec.ephemeral_container_common.name.as_str(), ec);
    }
    for old_ec in &old.spec.ephemeral_containers {
        let name = old_ec.ephemeral_container_common.name.as_str();
        match new_index.get(name) {
            None => errs.push(FieldError::forbidden(
                &spec_path,
                format!("existing ephemeral containers {name:?} may not be removed\n"),
            )),
            Some(new_ec) if !semantic_eq(*new_ec, old_ec) => {
                let spec_diff = format_ephemeral_container_diff(old_ec, new_ec);
                errs.push(FieldError::forbidden(
                    &spec_path,
                    format!(
                        "existing ephemeral containers {name:?} may not be changed\n{spec_diff}"
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`eq_ignoring_toleration_seconds`] agrees with upstream's
    /// copy-overwrite-compare on every combination of equal and different
    /// fields.
    #[test]
    fn toleration_comparison_matches_clone_and_compare() {
        let variant = |i: u8| Toleration {
            key: if i & 1 == 0 { "k" } else { "k2" }.to_owned(),
            operator: if i & 2 == 0 { "Exists" } else { "Equal" }.to_owned(),
            value: if i & 4 == 0 { "" } else { "v" }.to_owned(),
            effect: if i & 8 == 0 {
                "NoExecute"
            } else {
                "NoSchedule"
            }
            .to_owned(),
            toleration_seconds: match i >> 4 {
                0 => None,
                1 => Some(300),
                _ => Some(5),
            },
        };
        for a in 0..48_u8 {
            for b in 0..48_u8 {
                let (o, n) = (variant(a), variant(b));
                let mut clone = o.clone();
                clone.toleration_seconds = n.toleration_seconds;
                assert_eq!(
                    eq_ignoring_toleration_seconds(&o, &n),
                    clone == n,
                    "{a} {b}"
                );
            }
        }
    }
}
