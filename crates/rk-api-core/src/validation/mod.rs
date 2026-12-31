//! `core/v1` validation: ports of `k8s.io/kubernetes/pkg/apis/core/validation`
//! (Kubernetes v1.38.0) for the Phase-1 kinds.
//!
//! Every function returns an [`ErrorList`] whose paths, types and messages
//! match upstream, so `errs.to_status(GroupResource::new("", "Pod"), name)`
//! reproduces the apiserver's 422 response. The shared primitives
//! ([`FieldPath`], [`FieldError`], DNS / label validators, `ObjectMeta`
//! validation) live in `rk_api_meta::validation` and are re-exported here.
//!
//! Validation runs on **defaulted** objects (as the apiserver does after
//! `SetDefaults_*`): e.g. an empty `restartPolicy` is reported as `Required`.
//!
//! Known, documented deviations from upstream:
//! * struct-valued bad values (Go `%#v` of a nested struct) are omitted from
//!   messages; scalars, strings, `[]string` and `map[string]string` render
//!   exactly;
//! * the `pod updates may not change fields other than ...` message omits
//!   upstream's trailing `cmp.Diff` dump;
//! * feature-gated rules follow the v1.38 default gate set, and checks that
//!   need cluster configuration (service CIDRs, IP allocation) live in the
//!   registries, except the node-port range check, which
//!   [`validate_service_with_options`] performs against
//!   [`ServiceValidationOptions::node_port_range`] (default `30000-32767`).

#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

mod handlers;
mod misc;
mod options;
mod persistent_volume;
mod pod;
mod pod_resize;
mod pod_status;
mod pod_subresource;
mod pv;
mod rc;
mod resources;
mod service;
mod template_security;

pub use rk_api_meta::validation::*;

pub use self::handlers::validate_probe;
pub use self::misc::{
    validate_binding, validate_config_map, validate_config_map_update, validate_endpoints,
    validate_endpoints_update, validate_limit_range, validate_limit_range_update,
    validate_namespace, validate_namespace_update, validate_node, validate_node_status_update,
    validate_node_update, validate_secret, validate_secret_update, validate_service_account,
    validate_service_account_update, validate_taint_effect, validate_tolerations,
};
pub use self::options::PodValidationOptions;
pub use self::persistent_volume::validate_inline_persistent_volume_spec;
pub use self::pod::{
    APPARMOR_BETA_CONTAINER_ANNOTATION_PREFIX, MIRROR_POD_ANNOTATION_KEY, POD_DELETION_COST,
    ValidVolumes, is_valid_sysctl_name, validate_container_ports, validate_containers,
    validate_env, validate_env_from, validate_host_users, validate_node_selector, validate_pod,
    validate_pod_ephemeral_containers_update, validate_pod_host_name, validate_pod_spec,
    validate_pod_spec_with_options, validate_pod_specific_annotation_updates,
    validate_pod_specific_annotations, validate_pod_specific_annotations_with_options,
    validate_pod_template, validate_pod_template_spec, validate_pod_template_spec_with_options,
    validate_pod_template_update, validate_pod_update, validate_resize_policy,
    validate_volume_devices, validate_volumes,
};
pub use self::pod_resize::{
    RESIZE_NOT_REQUIRED, RESIZE_RESTART_CONTAINER, drop_non_resize_updates, validate_pod_resize,
};
pub use self::pod_status::{
    prepare_pod_status_update, validate_pod_status, validate_pod_status_update,
};
pub use self::pod_subresource::{
    compute_pod_qos, drop_non_ephemeral_container_updates, ephemeral_as_container, get_pod_qos,
};
pub use self::pv::{validate_persistent_volume, validate_persistent_volume_update};
pub use self::rc::{validate_replication_controller, validate_replication_controller_update};
pub use self::resources::{
    validate_container_resource_name, validate_resource_quantity_value,
    validate_resource_requirements,
};
pub use self::service::{
    DEFAULT_NODE_PORT_RANGE, MAX_CLIENT_IP_SERVICE_AFFINITY_SECONDS, ServiceValidationOptions,
    validate_load_balancer_status, validate_service, validate_service_cluster_ips_related_fields,
    validate_service_cluster_ips_with_old, validate_service_status_update, validate_service_update,
    validate_service_update_with_options, validate_service_with_options,
};
pub use self::template_security::{
    validate_app_armor_annotations_and_fields_match_on_create,
    validate_seccomp_annotations_and_fields,
};

use rk_api_meta::IntOrString;

/// `supportedPortProtocols` (sorted, as `sets.List` prints it).
pub const SUPPORTED_PORT_PROTOCOLS: [&str; 3] = ["SCTP", "TCP", "UDP"];

/// `core.MaxSecretSize` (1 MiB): ConfigMap and Secret payload limit.
pub const MAX_SECRET_SIZE: usize = 1024 * 1024;

/// `fileModeErrorMsg`.
pub const FILE_MODE_ERROR_MSG: &str = "must be a number between 0 and 0777 (octal), both inclusive";

/// `emptyDirModeErrorMsg`: `emptyDir.mode` also takes the sticky bit.
pub const EMPTY_DIR_MODE_ERROR_MSG: &str =
    "must be a number between 0 and 01777 (octal), both inclusive";

/// `ValidatePortNumOrName`.
#[must_use]
pub fn validate_port_num_or_name(port: &IntOrString, path: &FieldPath) -> ErrorList {
    if port.is_string() {
        let s = port.str_value();
        invalid_each(path, s.as_ref(), is_valid_port_name(&s))
    } else {
        let v = i64::from(port.int_val());
        invalid_each(path, v, is_valid_port_num(v))
    }
}

/// Port protocol: `Required` when empty, else one of
/// [`SUPPORTED_PORT_PROTOCOLS`].
fn validate_protocol(protocol: &str, path: &FieldPath) -> ErrorList {
    if protocol.is_empty() {
        FieldError::required(path, "").into()
    } else if !SUPPORTED_PORT_PROTOCOLS.contains(&protocol) {
        FieldError::not_supported(path, protocol, &SUPPORTED_PORT_PROTOCOLS).into()
    } else {
        ErrorList::new()
    }
}

/// `ValidateNonSpecialIP` / `ValidateEndpointIP`: a valid IP outside the
/// unspecified, loopback and link-local (unicast / multicast) ranges
/// (parsed with `netutils.ParseIPSloppy`, so leading-zero IPv4 octets are
/// left to [`is_valid_ip_for_legacy_field`]; pkg/apis/core/validation/
/// validation.go:8748-8768).
#[must_use]
pub fn validate_non_special_ip(ip: &str, path: &FieldPath) -> ErrorList {
    use std::net::IpAddr;
    let Some(addr) = parse_ip_sloppy(ip) else {
        return FieldError::invalid(path, ip, "must be a valid IP address").into();
    };
    let first6 = |a: std::net::Ipv6Addr| a.segments().first().copied().unwrap_or_default();
    // Go's `net.IP` classifies an IPv4-mapped IPv6 address as its IPv4 form.
    let msg = match addr.to_canonical() {
        a if a.is_unspecified() => Some(format!("may not be unspecified ({ip})")),
        a if a.is_loopback() => {
            Some("may not be in the loopback range (127.0.0.0/8, ::1/128)".to_owned())
        }
        IpAddr::V4(v4) if v4.is_link_local() => Some(LINK_LOCAL.to_owned()),
        IpAddr::V6(v6) if first6(v6) & 0xffc0 == 0xfe80 => Some(LINK_LOCAL.to_owned()),
        IpAddr::V4(v4) if matches!(v4.octets(), [224, 0, 0, _]) => {
            Some(LINK_LOCAL_MULTICAST.to_owned())
        }
        IpAddr::V6(v6) if first6(v6) & 0xff0f == 0xff02 => Some(LINK_LOCAL_MULTICAST.to_owned()),
        _ => None,
    };
    msg.map_or_else(ErrorList::new, |m| FieldError::invalid(path, ip, m).into())
}

const LINK_LOCAL: &str = "may not be in the link-local range (169.254.0.0/16, fe80::/10)";
const LINK_LOCAL_MULTICAST: &str =
    "may not be in the link-local multicast range (224.0.0.0/24, ff02::/10)";
