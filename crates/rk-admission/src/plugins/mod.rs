//! Built-in Phase-1 Kubernetes admission plugins.

use rk_api_core::{EnvFromSource, EnvVar, LocalObjectReference, Pod, VolumeSource};

pub mod certificate_subject_restriction;
pub mod default_ingress_class;
pub mod default_storage_class;
pub mod default_toleration_seconds;
pub mod limit_ranger;
pub mod namespace_lifecycle;
pub mod node_restriction;
pub mod pod_security;
pub mod priority;
pub mod pvc_resize;
pub mod resource_quota;
pub mod runtime_class;
pub mod service_account;
pub mod storage_object_in_use_protection;
pub mod taint_nodes_by_condition;

/// Upstream annotation key marking a static mirror Pod (`kubernetes.io/config.mirror`).
pub const MIRROR_POD_ANNOTATION_KEY: &str = "kubernetes.io/config.mirror";

/// Returns `true` if `pod` carries the `kubernetes.io/config.mirror` annotation.
#[inline]
#[must_use]
pub(crate) fn is_mirror_pod(pod: &Pod) -> bool {
    pod.metadata
        .annotations
        .as_ref()
        .is_some_and(|m| m.contains_key(MIRROR_POD_ANNOTATION_KEY))
}

/// `visitContainerSecretNames`: the Secrets named by `envFrom` and `env`.
fn container_secret_names<'a>(
    env_from: &'a [EnvFromSource],
    env: &'a [EnvVar],
) -> impl Iterator<Item = &'a str> {
    let env_from = env_from
        .iter()
        .filter_map(|e| e.secret_ref.as_deref())
        .map(|r| r.local_object_reference.name.as_str());
    let env = env
        .iter()
        .filter_map(|e| e.value_from.as_deref()?.secret_key_ref.as_deref())
        .map(|r| r.local_object_reference.name.as_str());
    env_from.chain(env)
}

fn container_references_config_map(env_from: &[EnvFromSource], env: &[EnvVar]) -> bool {
    for ef in env_from {
        if let Some(cm) = ef.config_map_ref.as_deref() {
            if !cm.local_object_reference.name.is_empty() {
                return true;
            }
        }
    }
    for e in env {
        if let Some(cm) = e
            .value_from
            .as_deref()
            .and_then(|vf| vf.config_map_key_ref.as_deref())
        {
            if !cm.local_object_reference.name.is_empty() {
                return true;
            }
        }
    }
    false
}

/// The Secrets named by one volume, `projected` sources included.
fn volume_secret_names<'a>(src: &'a VolumeSource) -> impl Iterator<Item = &'a str> {
    let local = |r: &'a Option<Box<LocalObjectReference>>| r.as_deref().map(|r| r.name.as_str());
    let named = [
        src.azure_file.as_deref().map(|v| v.secret_name.as_str()),
        src.secret.as_deref().map(|v| v.secret_name.as_str()),
        src.cephfs.as_deref().and_then(|v| local(&v.secret_ref)),
        src.cinder.as_deref().and_then(|v| local(&v.secret_ref)),
        src.flex_volume
            .as_deref()
            .and_then(|v| local(&v.secret_ref)),
        src.rbd.as_deref().and_then(|v| local(&v.secret_ref)),
        src.scale_io.as_deref().and_then(|v| local(&v.secret_ref)),
        src.iscsi.as_deref().and_then(|v| local(&v.secret_ref)),
        src.storageos.as_deref().and_then(|v| local(&v.secret_ref)),
        src.csi
            .as_deref()
            .and_then(|v| local(&v.node_publish_secret_ref)),
    ];
    let projected = src.projected.as_deref();
    let projected = projected
        .into_iter()
        .flat_map(|p| p.sources.iter().flatten())
        .filter_map(|s| s.secret.as_deref())
        .map(|s| s.local_object_reference.name.as_str());
    named.into_iter().flatten().chain(projected)
}

/// Exact port of upstream `podutil.VisitPodSecretNames(pod, ..., AllContainers)`
/// without `imagePullSecrets`: every non-empty Secret name in the
/// container/init/ephemeral `env`/`envFrom` and the volumes, with repeats.
pub(crate) fn pod_secret_names(pod: &Pod) -> impl Iterator<Item = &str> {
    let spec = &pod.spec;
    let containers = spec
        .init_containers
        .iter()
        .chain(spec.containers.iter().flatten())
        .flat_map(|c| container_secret_names(&c.env_from, &c.env));
    let ephemeral = spec
        .ephemeral_containers
        .iter()
        .map(|c| &c.ephemeral_container_common)
        .flat_map(|c| container_secret_names(&c.env_from, &c.env));
    let volumes = spec
        .volumes
        .iter()
        .flat_map(|v| volume_secret_names(&v.volume_source));
    containers
        .chain(ephemeral)
        .chain(volumes)
        .filter(|name| !name.is_empty())
}

/// Returns `true` if `pod` references any Secret by non-empty name via
/// `imagePullSecrets` or [`pod_secret_names`].
pub(crate) fn pod_references_any_secret(pod: &Pod) -> bool {
    let mut pull_secrets = pod.spec.image_pull_secrets.iter();
    pull_secrets.any(|r| !r.name.is_empty()) || pod_secret_names(pod).next().is_some()
}

/// Exact port of upstream `podutil.VisitPodConfigmapNames(pod, ..., AllContainers)`.
pub(crate) fn pod_references_any_config_map(pod: &Pod) -> bool {
    for c in pod
        .spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.iter().flatten())
    {
        if container_references_config_map(&c.env_from, &c.env) {
            return true;
        }
    }
    for ec in &pod.spec.ephemeral_containers {
        if container_references_config_map(
            &ec.ephemeral_container_common.env_from,
            &ec.ephemeral_container_common.env,
        ) {
            return true;
        }
    }
    for v in &pod.spec.volumes {
        if v.volume_source
            .config_map
            .as_deref()
            .is_some_and(|cm| !cm.local_object_reference.name.is_empty())
        {
            return true;
        }
        if let Some(proj) = v.volume_source.projected.as_deref() {
            for s in proj.sources.iter().flatten() {
                if s.config_map
                    .as_deref()
                    .is_some_and(|cm| !cm.local_object_reference.name.is_empty())
                {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use rk_api_core::{LocalObjectReference, Pod};

    use super::pod_references_any_secret;

    /// An empty `imagePullSecrets` name references nothing.
    #[test]
    fn only_a_named_pull_secret_is_a_reference() {
        for (names, want) in [
            (&[][..], false),
            (&[""][..], false),
            (&["registry"][..], true),
            (&["", "registry"][..], true),
        ] {
            let mut pod = Pod::default();
            pod.spec.image_pull_secrets = names
                .iter()
                .map(|n| LocalObjectReference {
                    name: (*n).to_owned(),
                })
                .collect();
            assert_eq!(pod_references_any_secret(&pod), want, "{names:?}");
        }
    }
}
