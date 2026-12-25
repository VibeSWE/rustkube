//! Node declared features (KEP-5328, upstream
//! `component-helpers/nodedeclaredfeatures` at v1.38.0): what this kubelet
//! reports in `Node.status.declaredFeatures`, and the kubelet's
//! `declaredFeaturesAdmitHandler`, which rejects a pod that needs a feature
//! the node does not declare.
//!
//! * [`features`] follows upstream `Discover` with the default v1.38 gates.
//!   Only what this kubelet does is declared: the scheduler leaves a resize or
//!   a DRA claim to a node that declares it. `ExtendWebSocketsToKubelet` is
//!   left out on purpose: the kubelet endpoint serves SPDY streams only and the
//!   API server terminates `WebSocket` clients. A `WebSocket` upgrade is a
//!   `GET`, so accepting it here would let `get nodes/proxy` run commands.
//! * [`admit`] infers what a pod needs (upstream `InferForScheduling`). Every
//!   feature it can find belongs to a gate that is off by default, so this
//!   kubelet never declares it: the pod fails instead of running with a field
//!   silently ignored. The API server drops those fields on its own, so a pod
//!   only gets here through a newer or differently configured one.

use rk_api_core::core_v1 as v1;

use crate::runtime::PodRuntime;

/// Upstream `lifecycle.PodFeatureUnsupported`.
pub(crate) const POD_FEATURE_UNSUPPORTED: &str = "PodFeatureUnsupported";

/// Features this kubelet always has, sorted.
const ALWAYS: [&str; 2] = [
    "DRAOptionalNodeOperations",
    "RestartAllContainersOnContainerExits",
];

/// Features that need a runtime with `UpdateContainerResources`, sorted.
const RESIZE: [&str; 3] = [
    "InPlacePodLevelResourcesVerticalScaling",
    "InPlacePodVerticalScalingInitContainers",
    "InPlacePodVerticalScalingMemoryBackedVolumes",
];

/// `status.declaredFeatures` of a node running `rt`, sorted (upstream
/// `Framework.DiscoverNodeFeatures`).
#[must_use]
pub(crate) fn features<R: PodRuntime + ?Sized>(rt: &R) -> Vec<String> {
    declared(rt.supports_resource_update())
}

fn declared(resize: bool) -> Vec<String> {
    let mut out: Vec<String> = ALWAYS
        .iter()
        .chain(RESIZE.iter().filter(|_| resize))
        .map(|&f| f.to_owned())
        .collect();
    out.sort_unstable();
    out
}

/// What the inference reads of one container of any kind.
struct ContainerView<'a> {
    security_context: Option<&'a v1::SecurityContext>,
    volume_mounts: &'a [v1::VolumeMount],
    host_cgroup_namespace: Option<bool>,
}

fn containers(spec: &v1::PodSpec) -> impl Iterator<Item = ContainerView<'_>> {
    spec.init_containers
        .iter()
        .chain(spec.containers.as_deref().unwrap_or_default())
        .map(|c| ContainerView {
            security_context: c.security_context.as_deref(),
            volume_mounts: &c.volume_mounts,
            host_cgroup_namespace: c.host_cgroup_namespace,
        })
        .chain(spec.ephemeral_containers.iter().map(|e| {
            let c = &e.ephemeral_container_common;
            ContainerView {
                security_context: c.security_context.as_deref(),
                volume_mounts: &c.volume_mounts,
                // Upstream: it cannot be set for an ephemeral container.
                host_cgroup_namespace: None,
            }
        }))
}

fn is_oci(profile: Option<&v1::SeccompProfile>) -> bool {
    profile.is_some_and(|p| p.type_ == "OCI")
}

fn wants_mldsa_certificate(spec: &v1::PodSpec) -> bool {
    spec.volumes
        .iter()
        .filter_map(|v| v.volume_source.projected.as_deref())
        .flat_map(|p| p.sources.iter().flatten())
        .filter_map(|s| s.pod_certificate.as_deref())
        .any(|c| matches!(c.key_type.as_str(), "MLDSA44" | "MLDSA65" | "MLDSA87"))
}

/// Node features `pod` needs that this kubelet never declares, sorted
/// (upstream `InferForPodScheduling` less the node's feature set).
fn missing(pod: &v1::Pod) -> Vec<&'static str> {
    let spec = &pod.spec;
    let any = |f: fn(&ContainerView<'_>) -> bool| containers(spec).any(|c| f(&c));
    let needs = [
        (
            "CgroupNamespacesSupport",
            any(|c| c.host_cgroup_namespace.is_some()),
        ),
        (
            "CgroupOptions",
            any(|c| {
                c.security_context
                    .and_then(|s| s.cgroup_options.as_deref())
                    .is_some_and(|o| o.mount_mode.is_some())
            }),
        ),
        (
            "DRAExtraNodeAllocatableResources",
            !pod.status.extra_node_allocatable_resources.is_empty(),
        ),
        (
            "NetworkIsolatedPods",
            spec.pod_network.as_deref() == Some("Isolated"),
        ),
        (
            "PerPodPIDLimit",
            spec.resources
                .as_deref()
                .and_then(|r| r.limits.as_ref())
                .is_some_and(|l| l.contains_key("pids")),
        ),
        ("PodCertificateMLDSA", wants_mldsa_certificate(spec)),
        (
            "SecurityProfileOCI",
            is_oci(
                spec.security_context
                    .as_deref()
                    .and_then(|s| s.seccomp_profile.as_deref()),
            ) || any(|c| {
                is_oci(
                    c.security_context
                        .and_then(|s| s.seccomp_profile.as_deref()),
                )
            }),
        ),
        (
            "UserNamespacesHostNetworkSupport",
            spec.host_network && spec.host_users == Some(false),
        ),
        (
            "VolumeBindMountOptions",
            any(|c| {
                c.volume_mounts
                    .iter()
                    .any(|m| !m.bind_mount_options.is_empty())
            }),
        ),
    ];
    needs
        .into_iter()
        .filter_map(|(name, needed)| needed.then_some(name))
        .collect()
}

/// Upstream `declaredFeaturesAdmitHandler.Admit`, for a pod being added.
///
/// # Errors
/// `(`[`POD_FEATURE_UNSUPPORTED`]`, "Pod requires node features that are not
/// available: <features>")`.
pub(crate) fn admit(pod: &v1::Pod) -> std::result::Result<(), (String, String)> {
    let missing = missing(pod);
    if missing.is_empty() {
        return Ok(());
    }
    Err((
        POD_FEATURE_UNSUPPORTED.to_owned(),
        format!(
            "Pod requires node features that are not available: {}",
            missing.join(", ")
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(json: &str) -> v1::Pod {
        let opts = rk_wire::DecodeOptions::default();
        rk_wire::decode_json(json.as_bytes(), &opts, &mut Vec::new()).expect("pod")
    }

    #[test]
    fn declares_what_the_runtime_allows_sorted() {
        assert_eq!(
            declared(true),
            [
                "DRAOptionalNodeOperations",
                "InPlacePodLevelResourcesVerticalScaling",
                "InPlacePodVerticalScalingInitContainers",
                "InPlacePodVerticalScalingMemoryBackedVolumes",
                "RestartAllContainersOnContainerExits",
            ]
        );
        assert_eq!(declared(false), ALWAYS);
    }

    /// Upstream's per-feature `InferForScheduling` tables.
    #[test]
    fn a_pod_needing_an_undeclared_feature_is_rejected() {
        let cases = [
            (r#""containers":[{"name":"c","image":"i"}]"#, ""),
            (
                r#""containers":[{"name":"c","hostCgroupNamespace":false}]"#,
                "CgroupNamespacesSupport",
            ),
            (
                r#""initContainers":[{"name":"c","securityContext":{"cgroupOptions":{"mountMode":"ReadWrite"}}}]"#,
                "CgroupOptions",
            ),
            (r#""podNetwork":"Isolated""#, "NetworkIsolatedPods"),
            (r#""podNetwork":"Default""#, ""),
            (r#""resources":{"limits":{"pids":"100"}}"#, "PerPodPIDLimit"),
            (r#""resources":{"limits":{"cpu":"1"}}"#, ""),
            (
                r#""volumes":[{"name":"v","projected":{"sources":[{"podCertificate":{"signerName":"a/b","keyType":"MLDSA65"}}]}}]"#,
                "PodCertificateMLDSA",
            ),
            (
                r#""volumes":[{"name":"v","projected":{"sources":[{"podCertificate":{"signerName":"a/b","keyType":"ED25519"}}]}}]"#,
                "",
            ),
            (
                r#""securityContext":{"seccompProfile":{"type":"OCI"}}"#,
                "SecurityProfileOCI",
            ),
            (
                r#""ephemeralContainers":[{"name":"d","securityContext":{"seccompProfile":{"type":"OCI"}}}]"#,
                "SecurityProfileOCI",
            ),
            (
                r#""securityContext":{"seccompProfile":{"type":"RuntimeDefault"}}"#,
                "",
            ),
            (
                r#""hostNetwork":true,"hostUsers":false"#,
                "UserNamespacesHostNetworkSupport",
            ),
            (r#""hostNetwork":true,"hostUsers":true"#, ""),
            (r#""hostUsers":false"#, ""),
            (
                r#""containers":[{"name":"c","volumeMounts":[{"name":"v","mountPath":"/v","bindMountOptions":["noexec"]}]}]"#,
                "VolumeBindMountOptions",
            ),
        ];
        for (spec, want) in cases {
            let p = pod(&format!(r#"{{"spec":{{{spec}}}}}"#));
            assert_eq!(missing(&p).join(","), want, "{spec}");
        }
    }

    #[test]
    fn the_message_lists_every_missing_feature() {
        let p = pod(
            r#"{"spec":{"hostNetwork":true,"hostUsers":false,"resources":{"limits":{"pids":"1"}}},"status":{"extraNodeAllocatableResources":[{}]}}"#,
        );
        assert_eq!(
            admit(&p),
            Err((
                "PodFeatureUnsupported".to_owned(),
                "Pod requires node features that are not available: \
                 DRAExtraNodeAllocatableResources, PerPodPIDLimit, \
                 UserNamespacesHostNetworkSupport"
                    .to_owned()
            ))
        );
    }
}
