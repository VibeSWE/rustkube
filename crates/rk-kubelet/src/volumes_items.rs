//! `items`, `defaultMode` and `defaultUser` of the volumes whose files the
//! kubelet writes (`secret`, `configMap`, `downwardAPI`, `projected`).

use rk_api_core::core_v1 as v1;
use rk_projected::{DEFAULT_MODE, DownwardApiField, DownwardApiItem, KeyToPath};

use crate::downward::{PodRuntimeFacts, field_ref_value, resource_field_value};
use crate::error::{ErrorKind, Result, err};

fn mode_of(m: Option<i32>) -> Option<u32> {
    m.and_then(|m| u32::try_from(m).ok())
}

/// `defaultMode`, else `0644`.
pub(crate) fn default_mode(m: Option<i32>) -> u32 {
    mode_of(m).unwrap_or(DEFAULT_MODE)
}

/// A `user` / `defaultUser` field as a UID.
pub(crate) fn uid(user: Option<i64>) -> Option<u32> {
    user.and_then(|u| u32::try_from(u).ok())
}

/// Owner of the volume files that name no `user` themselves: the volume's
/// `defaultUser`, else the pod's `runAsUser`, else (`None`) root.
pub(crate) fn file_owner(pod: &v1::Pod, default_user: Option<i64>) -> Option<u32> {
    let run_as_user = || uid(pod.spec.security_context.as_ref()?.run_as_user);
    uid(default_user).or_else(run_as_user)
}

/// `items[]` of a `secret` or `configMap` source.
pub(crate) fn key_to_paths(items: &[v1::KeyToPath]) -> Vec<KeyToPath> {
    items
        .iter()
        .map(|i| KeyToPath {
            key: i.key.clone(),
            path: i.path.clone(),
            mode: mode_of(i.mode),
            user: uid(i.user),
        })
        .collect()
}

/// `items[]` of a `downwardAPI` source, resolved against `pod`.
pub(crate) fn downward_items(
    pod: &v1::Pod,
    files: &[v1::DownwardAPIVolumeFile],
    facts: &PodRuntimeFacts,
) -> Result<Vec<DownwardApiItem>> {
    files
        .iter()
        .map(|f| {
            let field = if let Some(fr) = &f.field_ref {
                match fr.field_path.as_str() {
                    "metadata.name" => DownwardApiField::Name,
                    "metadata.namespace" => DownwardApiField::Namespace,
                    "metadata.uid" => DownwardApiField::Uid,
                    "metadata.labels" => DownwardApiField::Labels,
                    "metadata.annotations" => DownwardApiField::Annotations,
                    other => {
                        DownwardApiField::Resolved(field_ref_value(pod, other, facts)?.into_bytes())
                    }
                }
            } else if let Some(rf) = &f.resource_field_ref {
                DownwardApiField::Resolved(resource_field_value(pod, "", rf, facts)?.into_bytes())
            } else {
                return Err(err(
                    ErrorKind::Volume,
                    format!("downwardAPI item {:?} has no source", f.path),
                ));
            };
            Ok(DownwardApiItem {
                path: f.path.clone(),
                field,
                mode: mode_of(f.mode),
                user: uid(f.user),
            })
        })
        .collect()
}
