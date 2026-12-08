//! `ServiceAccount` built-in admission plugin.
//!
//! Mirrors upstream `k8s.io/kubernetes/plugin/pkg/admission/serviceaccount/admission.go`:
//! * On **mirror Pods** (`kubernetes.io/config.mirror` annotation): NEVER mutates
//!   `serviceAccountName`, `imagePullSecrets`, or token volumes; rejects mirror Pods
//!   that reference any ServiceAccount, Secret, `imagePullSecrets`, or
//!   `serviceAccountToken` volume projection.
//! * On ordinary `Pod` `Create`:
//!   - Defaults empty `spec.serviceAccountName` to `"default"` (syncing the
//!     deprecated `spec.serviceAccount` alias).
//!   - Verifies the referenced `ServiceAccount` exists in the pod's namespace
//!     (rejecting with HTTP `403 Forbidden` if absent).
//!   - Copies `sa.image_pull_secrets` ONLY when `pod.spec.image_pull_secrets` is empty
//!     (does NOT merge into a non-empty Pod `imagePullSecrets` list).
//!   - Unless automounting is disabled (`pod.spec.automountServiceAccountToken == Some(false)`
//!     or `None` with `sa.automount_service_account_token == Some(false)`), injects
//!     the exact upstream projected ServiceAccount token volume (`kube-api-access-<suffix>`,
//!     `token` with `expirationSeconds = 3607`, `kube-root-ca.crt` ConfigMap,
//!     `namespace` downwardAPI, `defaultMode = 0644` / `420`) and mounts it
//!     read-only at `/var/run/secrets/kubernetes.io/serviceaccount`.
//!   - Enforces mountable secrets (`sa.secrets` / `sa.image_pull_secrets`) when
//!     `limit_secret_references` or `kubernetes.io/enforce-mountable-secrets: "true"`
//!     is enabled.
//! * On `pods/ephemeralcontainers` `Update`: verifies `serviceAccountName` exists and
//!   enforces mountable secrets for ephemeral containers when enabled.
//! * Strictly idempotent: re-running on an already-mutated pod produces zero changes.

use rk_api_core::{
    ConfigMapProjection, DownwardAPIProjection, DownwardAPIVolumeFile, KeyToPath,
    LocalObjectReference, ObjectFieldSelector, Pod, PodSpec, ProjectedVolumeSource,
    ServiceAccountTokenProjection, Volume, VolumeMount, VolumeProjection, VolumeSource,
};
use rk_api_meta::GroupResource;

use crate::chain::{AdmissionPhase, StateNeeds};
use crate::error::AdmissionError;
use crate::lookup::{ClusterStateLookup, ServiceAccountInfo};
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};
use crate::plugins::{is_mirror_pod, pod_references_any_secret};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "ServiceAccount";

/// Default `ServiceAccount` name injected when a pod leaves `serviceAccountName` empty.
pub const DEFAULT_SERVICE_ACCOUNT_NAME: &str = "default";

/// Default mount path for projected ServiceAccount credentials.
pub const SERVICE_ACCOUNT_TOKEN_MOUNT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// Prefix for projected ServiceAccount token volumes (`kube-api-access-<5-char>`).
pub const KUBE_API_ACCESS_VOLUME_PREFIX: &str = "kube-api-access-";

/// Default bound token expiration seconds (`3607`, matching upstream Kubernetes).
pub const DEFAULT_TOKEN_EXPIRATION_SECONDS: i64 = 3607;

/// Name of the cluster root-CA ConfigMap projected into pods.
pub const ROOT_CA_CONFIG_MAP_NAME: &str = "kube-root-ca.crt";

/// Key and path of the root CA certificate inside [`ROOT_CA_CONFIG_MAP_NAME`].
pub const ROOT_CA_KEY: &str = "ca.crt";

/// Default UNIX mode for projected ServiceAccount volumes (`0644` = `420`).
pub const PROJECTED_VOLUME_DEFAULT_MODE: i32 = 0o644;

/// Upstream `k8s.io/apimachinery/pkg/util/rand.alphanums` safe alphabet (27 chars).
const SAFE_ALPHANUMS: &[u8; 27] = b"bcdfghjklmnpqrstvwxz2456789";

/// The [`StateNeeds`] of `ServiceAccount` in `phase`: the Pod's
/// `ServiceAccount` on a main-resource Pod `Create` (both phases) and on a
/// `pods/ephemeralcontainers` `Update` ([`validate`] only).
#[must_use]
pub fn state_needs(phase: AdmissionPhase, attrs: &AdmissionAttributes) -> StateNeeds {
    let create = attrs.operation == AdmissionOperation::Create && !attrs.has_subresource();
    let ephemeral = phase == AdmissionPhase::Validate
        && attrs.operation == AdmissionOperation::Update
        && attrs.subresource_str() == "ephemeralcontainers";
    StateNeeds {
        service_account: attrs.is_core_resource("pods") && (create || ephemeral),
        ..StateNeeds::NONE
    }
}

fn should_ignore(attrs: &AdmissionAttributes, obj: &AdmissionObject) -> bool {
    if !attrs.is_core_resource("pods") {
        return true;
    }
    if !matches!(attrs.subresource_str(), "" | "ephemeralcontainers") {
        return true;
    }
    obj.as_pod().is_none()
}

/// Mutating phase of `ServiceAccount` admission.
pub fn mutate(
    attrs: &AdmissionAttributes,
    obj: &mut AdmissionObject,
    state: &dyn ClusterStateLookup,
    token_expiration_seconds: i64,
    limit_secret_references: bool,
) -> Result<(), AdmissionError> {
    if should_ignore(attrs, obj) {
        return Ok(());
    }
    if attrs.operation != AdmissionOperation::Create || attrs.has_subresource() {
        return Ok(());
    }

    let is_mirror = obj.as_pod().is_some_and(is_mirror_pod);
    if is_mirror {
        // Mirror pods MUST NOT be mutated; validate immediately (upstream admission.go:151).
        return validate(attrs, obj, state, limit_secret_references);
    }

    let Some(pod) = obj.as_pod_mut() else {
        return Ok(());
    };
    // Borrowed from `pod.metadata`, which nothing below mutates (only
    // `pod.spec` changes), instead of copied into two `String`s.
    let namespace = attrs.effective_namespace_in(&pod.metadata);
    let pod_name = attrs.effective_name_in(&pod.metadata);

    // 1. Default and sync serviceAccountName / deprecated serviceAccount.
    if pod.spec.service_account_name.is_empty() {
        if !pod.spec.service_account.is_empty() {
            pod.spec
                .service_account_name
                .clone_from(&pod.spec.service_account);
        } else {
            DEFAULT_SERVICE_ACCOUNT_NAME.clone_into(&mut pod.spec.service_account_name);
        }
    }
    pod.spec
        .service_account
        .clone_from(&pod.spec.service_account_name);

    // 2. Verify referenced ServiceAccount exists.
    let sa = lookup_service_account(state, namespace, &pod.spec.service_account_name, pod_name)?;

    // 3. Mount projected ServiceAccount token volume if automounting is enabled.
    if should_automount(&pod.spec, &sa) {
        mount_projected_token_volume(
            &mut pod.spec,
            namespace,
            pod_name,
            &sa,
            token_expiration_seconds,
        );
    }

    // 4. Copy imagePullSecrets ONLY when the Pod specifies none (upstream admission.go:169).
    if pod.spec.image_pull_secrets.is_empty() {
        for secret_name in &sa.image_pull_secrets {
            if !secret_name.is_empty() {
                pod.spec.image_pull_secrets.push(LocalObjectReference {
                    name: secret_name.clone(),
                });
            }
        }
    }

    // Upstream `Admit` calls `Validate` before returning (admission.go:176).
    // For this non-mirror Pod `Create` (no subresource), `validate` reduces
    // to re-resolving `(namespace, spec.serviceAccountName)` — the exact
    // lookup that just succeeded above, `serviceAccountName` being non-empty
    // after step 1 — and enforcing its mountable secrets: reuse `sa`
    // instead of a second lookup and `ServiceAccountInfo` clone.
    if limit_secret_references || sa.enforce_mountable_secrets {
        enforce_pod_secret_references(pod, &pod.spec.service_account_name, &sa, pod_name)?;
    }
    Ok(())
}

/// Validating phase of `ServiceAccount` admission.
pub fn validate(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    state: &dyn ClusterStateLookup,
    limit_secret_references: bool,
) -> Result<(), AdmissionError> {
    if should_ignore(attrs, obj) {
        return Ok(());
    }
    let Some(pod) = obj.as_pod() else {
        return Ok(());
    };

    let namespace = attrs.effective_namespace(obj);
    let pod_name = attrs.effective_name(obj);

    if attrs.operation == AdmissionOperation::Update
        && attrs.subresource_str() == "ephemeralcontainers"
    {
        return validate_ephemeral_containers(
            pod,
            namespace,
            pod_name,
            state,
            limit_secret_references,
        );
    }

    if attrs.operation != AdmissionOperation::Create || attrs.has_subresource() {
        return Ok(());
    }

    if is_mirror_pod(pod) {
        return validate_mirror_pod(pod, pod_name);
    }

    let sa_name = if !pod.spec.service_account_name.is_empty() {
        pod.spec.service_account_name.as_str()
    } else if !pod.spec.service_account.is_empty() {
        pod.spec.service_account.as_str()
    } else {
        let msg = format!("no service account specified for pod {namespace}/{pod_name}");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    };

    let sa = lookup_service_account(state, namespace, sa_name, pod_name)?;
    if limit_secret_references || sa.enforce_mountable_secrets {
        enforce_pod_secret_references(pod, sa_name, &sa, pod_name)?;
    }

    Ok(())
}

fn validate_mirror_pod(pod: &Pod, pod_name: &str) -> Result<(), AdmissionError> {
    if !pod.spec.service_account_name.is_empty() || !pod.spec.service_account.is_empty() {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            "a mirror pod may not reference service accounts",
        ));
    }
    if pod_references_any_secret(pod) {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            "a mirror pod may not reference secrets",
        ));
    }
    for v in &pod.spec.volumes {
        if let Some(proj) = v.volume_source.projected.as_deref() {
            if proj
                .sources
                .iter()
                .flatten()
                .any(|s| s.service_account_token.is_some())
            {
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "pods"),
                    pod_name,
                    "a mirror pod may not use ServiceAccountToken volume projections",
                ));
            }
        }
    }
    Ok(())
}

fn validate_ephemeral_containers(
    pod: &Pod,
    namespace: &str,
    pod_name: &str,
    state: &dyn ClusterStateLookup,
    limit_secret_references: bool,
) -> Result<(), AdmissionError> {
    if pod.spec.service_account_name.is_empty() {
        let msg = format!("no service account specified for pod {namespace}/{pod_name}");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    }
    let sa_name = pod.spec.service_account_name.as_str();
    let sa = lookup_service_account(state, namespace, sa_name, pod_name)?;
    if !(limit_secret_references || sa.enforce_mountable_secrets) {
        return Ok(());
    }

    for ec in &pod.spec.ephemeral_containers {
        let c = &ec.ephemeral_container_common;
        for env in &c.env {
            if let Some(sr) = env
                .value_from
                .as_deref()
                .and_then(|vf| vf.secret_key_ref.as_deref())
            {
                let secret_name = sr.local_object_reference.name.as_str();
                if !sa.secrets.iter().any(|s| s == secret_name) {
                    let msg = format!(
                        "ephemeral container {} with envVar {} referencing secret.secretName=\"{secret_name}\" is not allowed because service account {sa_name} does not reference that secret",
                        c.name, env.name
                    );
                    return Err(AdmissionError::forbidden(
                        PLUGIN_NAME,
                        GroupResource::new("", "pods"),
                        pod_name,
                        &msg,
                    ));
                }
            }
        }
        for ef in &c.env_from {
            if let Some(sr) = ef.secret_ref.as_deref() {
                let secret_name = sr.local_object_reference.name.as_str();
                if !sa.secrets.iter().any(|s| s == secret_name) {
                    let msg = format!(
                        "ephemeral container {} with envFrom referencing secret.secretName=\"{secret_name}\" is not allowed because service account {sa_name} does not reference that secret",
                        c.name
                    );
                    return Err(AdmissionError::forbidden(
                        PLUGIN_NAME,
                        GroupResource::new("", "pods"),
                        pod_name,
                        &msg,
                    ));
                }
            }
        }
    }

    Ok(())
}

fn enforce_pod_secret_references(
    pod: &Pod,
    sa_name: &str,
    sa: &ServiceAccountInfo,
    pod_name: &str,
) -> Result<(), AdmissionError> {
    let has_mountable = |name: &str| sa.secrets.iter().any(|s| s == name);

    for volume in &pod.spec.volumes {
        if let Some(secret_src) = volume.volume_source.secret.as_deref() {
            let secret_name = secret_src.secret_name.as_str();
            if !has_mountable(secret_name) {
                let msg = format!(
                    "volume with secret.secretName=\"{secret_name}\" is not allowed because service account {sa_name} does not reference that secret"
                );
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "pods"),
                    pod_name,
                    &msg,
                ));
            }
        }
    }

    for (label, container) in pod
        .spec
        .init_containers
        .iter()
        .map(|c| ("init container", c))
        .chain(
            pod.spec
                .containers
                .iter()
                .flatten()
                .map(|c| ("container", c)),
        )
    {
        for env in &container.env {
            if let Some(sr) = env
                .value_from
                .as_deref()
                .and_then(|vf| vf.secret_key_ref.as_deref())
            {
                let secret_name = sr.local_object_reference.name.as_str();
                if !has_mountable(secret_name) {
                    let msg = format!(
                        "{label} {} with envVar {} referencing secret.secretName=\"{secret_name}\" is not allowed because service account {sa_name} does not reference that secret",
                        container.name, env.name
                    );
                    return Err(AdmissionError::forbidden(
                        PLUGIN_NAME,
                        GroupResource::new("", "pods"),
                        pod_name,
                        &msg,
                    ));
                }
            }
        }
        for ef in &container.env_from {
            if let Some(sr) = ef.secret_ref.as_deref() {
                let secret_name = sr.local_object_reference.name.as_str();
                if !has_mountable(secret_name) {
                    let msg = format!(
                        "{label} {} with envFrom referencing secret.secretName=\"{secret_name}\" is not allowed because service account {sa_name} does not reference that secret",
                        container.name
                    );
                    return Err(AdmissionError::forbidden(
                        PLUGIN_NAME,
                        GroupResource::new("", "pods"),
                        pod_name,
                        &msg,
                    ));
                }
            }
        }
    }

    for (idx, pull_ref) in pod.spec.image_pull_secrets.iter().enumerate() {
        if !sa.image_pull_secrets.iter().any(|s| s == &pull_ref.name) {
            let msg = format!(
                "imagePullSecrets[{idx}].name=\"{}\" is not allowed because service account {sa_name} does not reference that imagePullSecret",
                pull_ref.name
            );
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "pods"),
                pod_name,
                &msg,
            ));
        }
    }

    Ok(())
}

fn lookup_service_account(
    state: &dyn ClusterStateLookup,
    namespace: &str,
    sa_name: &str,
    pod_name: &str,
) -> Result<ServiceAccountInfo, AdmissionError> {
    state.get_service_account(namespace, sa_name).ok_or_else(|| {
        let msg = format!(
            "error looking up service account {namespace}/{sa_name}: serviceaccount \"{sa_name}\" not found"
        );
        AdmissionError::forbidden(PLUGIN_NAME, GroupResource::new("", "pods"), pod_name, &msg)
    })
}

fn should_automount(spec: &PodSpec, sa: &ServiceAccountInfo) -> bool {
    match spec.automount_service_account_token {
        Some(explicit) => explicit,
        None => sa.automount_service_account_token != Some(false),
    }
}

fn mounts_token_path(mounts: &[VolumeMount]) -> bool {
    mounts
        .iter()
        .any(|m| m.mount_path.trim_end_matches('/') == SERVICE_ACCOUNT_TOKEN_MOUNT_PATH)
}

fn any_container_needs_mount(spec: &PodSpec) -> bool {
    let reg_needs = spec
        .containers
        .iter()
        .flatten()
        .any(|c| !mounts_token_path(&c.volume_mounts));
    if reg_needs {
        return true;
    }
    let init_needs = spec
        .init_containers
        .iter()
        .any(|c| !mounts_token_path(&c.volume_mounts));
    if init_needs {
        return true;
    }
    spec.ephemeral_containers
        .iter()
        .any(|c| !mounts_token_path(&c.ephemeral_container_common.volume_mounts))
}

fn existing_projected_token_volume_name(volumes: &[Volume]) -> Option<String> {
    for vol in volumes {
        if !vol.name.starts_with(KUBE_API_ACCESS_VOLUME_PREFIX) {
            continue;
        }
        if let Some(proj) = vol.volume_source.projected.as_deref() {
            let has_token = proj
                .sources
                .iter()
                .flatten()
                .any(|s| s.service_account_token.is_some());
            if has_token {
                return Some(vol.name.clone());
            }
        }
    }
    None
}

fn mount_projected_token_volume(
    spec: &mut PodSpec,
    namespace: &str,
    pod_name: &str,
    sa: &ServiceAccountInfo,
    token_expiration_seconds: i64,
) {
    if !any_container_needs_mount(spec) {
        return;
    }

    let volume_name = if let Some(existing) = existing_projected_token_volume_name(&spec.volumes) {
        existing
    } else {
        let name = deterministic_volume_name(
            &spec.volumes,
            namespace,
            pod_name,
            &spec.service_account_name,
            &sa.uid,
        );
        spec.volumes
            .push(build_projected_volume(&name, token_expiration_seconds));
        name
    };

    let make_mount = || VolumeMount {
        name: volume_name.clone(),
        read_only: true,
        mount_path: SERVICE_ACCOUNT_TOKEN_MOUNT_PATH.to_owned(),
        ..VolumeMount::default()
    };

    for c in spec.containers.iter_mut().flatten() {
        if !mounts_token_path(&c.volume_mounts) {
            c.volume_mounts.push(make_mount());
        }
    }
    for c in &mut spec.init_containers {
        if !mounts_token_path(&c.volume_mounts) {
            c.volume_mounts.push(make_mount());
        }
    }
    for c in &mut spec.ephemeral_containers {
        if !mounts_token_path(&c.ephemeral_container_common.volume_mounts) {
            c.ephemeral_container_common
                .volume_mounts
                .push(make_mount());
        }
    }
}

fn build_projected_volume(name: &str, token_expiration_seconds: i64) -> Volume {
    let token_proj = VolumeProjection {
        service_account_token: Some(Box::new(ServiceAccountTokenProjection {
            audience: String::new(),
            expiration_seconds: Some(token_expiration_seconds),
            path: "token".to_owned(),
            user: None,
        })),
        ..VolumeProjection::default()
    };

    let ca_proj = VolumeProjection {
        config_map: Some(Box::new(ConfigMapProjection {
            local_object_reference: LocalObjectReference {
                name: ROOT_CA_CONFIG_MAP_NAME.to_owned(),
            },
            items: vec![KeyToPath {
                key: ROOT_CA_KEY.to_owned(),
                path: ROOT_CA_KEY.to_owned(),
                mode: None,
                user: None,
            }],
            optional: None,
        })),
        ..VolumeProjection::default()
    };

    let ns_proj = VolumeProjection {
        downward_api: Some(Box::new(DownwardAPIProjection {
            items: vec![DownwardAPIVolumeFile {
                path: "namespace".to_owned(),
                field_ref: Some(Box::new(ObjectFieldSelector {
                    api_version: "v1".to_owned(),
                    field_path: "metadata.namespace".to_owned(),
                })),
                resource_field_ref: None,
                mode: None,
                user: None,
            }],
        })),
        ..VolumeProjection::default()
    };

    Volume {
        name: name.to_owned(),
        volume_source: VolumeSource {
            projected: Some(Box::new(ProjectedVolumeSource {
                sources: Some(vec![token_proj, ca_proj, ns_proj]),
                default_mode: Some(PROJECTED_VOLUME_DEFAULT_MODE),
                default_user: None,
            })),
            ..VolumeSource::default()
        },
    }
}

/// Generates a deterministic, collision-free `kube-api-access-<5-char>` volume name
/// using FNV-1a 64-bit hashing over `(namespace, pod_name, sa_name, sa_uid, salt)`.
fn deterministic_volume_name(
    existing_volumes: &[Volume],
    namespace: &str,
    pod_name: &str,
    sa_name: &str,
    sa_uid: &str,
) -> String {
    let mut salt: u64 = 0;
    loop {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for part in [
            namespace.as_bytes(),
            pod_name.as_bytes(),
            sa_name.as_bytes(),
            sa_uid.as_bytes(),
        ] {
            for &b in part {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in salt.to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }

        let mut candidate = String::with_capacity(KUBE_API_ACCESS_VOLUME_PREFIX.len() + 5);
        candidate.push_str(KUBE_API_ACCESS_VOLUME_PREFIX);
        let base = u64::try_from(SAFE_ALPHANUMS.len()).unwrap_or(27);
        let mut rem = h;
        for _ in 0..5 {
            let idx = usize::try_from(rem % base).unwrap_or(0);
            rem /= base;
            if let Some(&ch) = SAFE_ALPHANUMS.get(idx) {
                candidate.push(char::from(ch));
            }
        }

        if !existing_volumes.iter().any(|v| v.name == candidate) {
            return candidate;
        }
        salt = salt.wrapping_add(1);
    }
}
