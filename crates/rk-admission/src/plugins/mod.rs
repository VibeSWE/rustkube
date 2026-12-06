//! Built-in Phase-1 Kubernetes admission plugins.

use rk_api_core::{EnvFromSource, EnvVar, Pod, VolumeSource};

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

fn container_references_secret(env_from: &[EnvFromSource], env: &[EnvVar]) -> bool {
    for ef in env_from {
        if let Some(sr) = ef.secret_ref.as_deref() {
            if !sr.local_object_reference.name.is_empty() {
                return true;
            }
        }
    }
    for e in env {
        if let Some(sr) = e
            .value_from
            .as_deref()
            .and_then(|vf| vf.secret_key_ref.as_deref())
        {
            if !sr.local_object_reference.name.is_empty() {
                return true;
            }
        }
    }
    false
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

fn volume_source_references_secret(src: &VolumeSource) -> bool {
    if src
        .azure_file
        .as_deref()
        .is_some_and(|v| !v.secret_name.is_empty())
    {
        return true;
    }
    if src
        .cephfs
        .as_deref()
        .and_then(|v| v.secret_ref.as_deref())
        .is_some_and(|r| !r.name.is_empty())
    {
        return true;
    }
    if src
        .cinder
        .as_deref()
        .and_then(|v| v.secret_ref.as_deref())
        .is_some_and(|r| !r.name.is_empty())
    {
        return true;
    }
    if src
        .flex_volume
        .as_deref()
        .and_then(|v| v.secret_ref.as_deref())
        .is_some_and(|r| !r.name.is_empty())
    {
        return true;
    }
    if let Some(proj) = src.projected.as_deref() {
        for s in proj.sources.iter().flatten() {
            if s.secret
                .as_deref()
                .is_some_and(|sec| !sec.local_object_reference.name.is_empty())
            {
                return true;
            }
        }
    }
    if src
        .rbd
        .as_deref()
        .and_then(|v| v.secret_ref.as_deref())
        .is_some_and(|r| !r.name.is_empty())
    {
        return true;
    }
    if src
        .secret
        .as_deref()
        .is_some_and(|v| !v.secret_name.is_empty())
    {
        return true;
    }
    if src
        .scale_io
        .as_deref()
        .and_then(|v| v.secret_ref.as_deref())
        .is_some_and(|r| !r.name.is_empty())
    {
        return true;
    }
    if src
        .iscsi
        .as_deref()
        .and_then(|v| v.secret_ref.as_deref())
        .is_some_and(|r| !r.name.is_empty())
    {
        return true;
    }
    if src
        .storageos
        .as_deref()
        .and_then(|v| v.secret_ref.as_deref())
        .is_some_and(|r| !r.name.is_empty())
    {
        return true;
    }
    if src
        .csi
        .as_deref()
        .and_then(|v| v.node_publish_secret_ref.as_deref())
        .is_some_and(|r| !r.name.is_empty())
    {
        return true;
    }
    false
}

/// Exact port of upstream `podutil.VisitPodSecretNames(pod, ..., AllContainers)`:
/// returns `true` if `pod` references any Secret by non-empty name via
/// `imagePullSecrets`, container/init/ephemeral `env`/`envFrom`, or volumes.
pub(crate) fn pod_references_any_secret(pod: &Pod) -> bool {
    if pod
        .spec
        .image_pull_secrets
        .iter()
        .any(|r| !r.name.is_empty())
    {
        return true;
    }
    for c in pod
        .spec
        .init_containers
        .iter()
        .chain(pod.spec.containers.iter().flatten())
    {
        if container_references_secret(&c.env_from, &c.env) {
            return true;
        }
    }
    for ec in &pod.spec.ephemeral_containers {
        if container_references_secret(
            &ec.ephemeral_container_common.env_from,
            &ec.ephemeral_container_common.env,
        ) {
            return true;
        }
    }
    pod.spec
        .volumes
        .iter()
        .any(|v| volume_source_references_secret(&v.volume_source))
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
