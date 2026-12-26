//! Checks and inputs of a PVC-backed CSI publication that the kubelet
//! resolves before any node RPC (upstream `operationGenerator`,
//! `csiAttacher.MountDevice` and `csiMountMgr.SetUpAt`):
//!
//! * [`node_affinity_hold`]: the bound PV's required `nodeAffinity` is
//!   checked against the **current** labels of this kubelet's Node for
//!   every **new** mount (`checkNodeAffinity` → `CheckNodeAffinity` runs
//!   inside the mount operation, never in the desired-state populator). A
//!   pod restored already bound, created with an explicit `nodeName`, or
//!   whose node labels changed never had that checked by the scheduler. A
//!   mismatch, a missing Node or an unknown `nodeName` holds that mount
//!   (retried). For CSI claims the CSI host runs it right before every
//!   `NodeStageVolume` / `NodePublishVolume` attempt (retries included);
//!   for a `hostPath` / `local` claim the kubelet checks it while planning,
//!   but a refresh keeps the handle of a claim that is already set up
//!   (`fetch_volume_sources_with`), so a label change never stalls a
//!   running pod's projected tokens, ConfigMaps or Secrets.
//! * [`operation_csi_volume`]: the whole CSI decision re-derived from the
//!   **current** PV and `CSIDriver` for one operation (adoption
//!   eligibility, the local volume context with its ownership handoff,
//!   `fsGroupPolicy`, access modes and secret references), so a delayed
//!   attempt never runs on a plan the cluster has since withdrawn.
//! * [`node_secrets`]: `spec.csi.nodeStageSecretRef` /
//!   `nodePublishSecretRef` are resolved through the API at operation time
//!   (`getCredentialsFromSecret`) by the CSI host: the stage Secret only
//!   for an actual stage, the publish Secret for each publication attempt.
//!   An unresolvable reference holds that operation (retried) without
//!   touching existing mounts. The values live only in memory
//!   ([`CsiSecrets`] never prints them) and never reach a journal.
//! * [`driver_fs_group_policy`]: `CSIDriver.spec.fsGroupPolicy` (empty: the
//!   upstream default `ReadWriteOnceWithFSType`, also for a missing
//!   `CSIDriver`).
//! * [`check_claim_volume_mode`]: a claim used through `volumeMounts` must
//!   be `Filesystem`, one used through `volumeDevices` must be `Block`
//!   (upstream `desiredStateOfWorldPopulator`).

use std::collections::BTreeMap;
use std::fmt;

use rk_api_core::core_v1 as v1;
use rk_api_storage::CSIDriver;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient};

use crate::api::{NodeObj, SecretObj};
use crate::error::{Error, ErrorKind, Result, err};

/// Resolved CSI node secret data (`key → value`). `Debug` prints the keys
/// only: the values are credentials and never reach a log line, an event
/// or an error message.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CsiSecrets(pub BTreeMap<String, String>);

impl fmt::Debug for CsiSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|k| (k, "<redacted>")))
            .finish()
    }
}

/// A `spec.csi.node{Stage,Publish}SecretRef` (only the reference: the CSI
/// host resolves it at operation time with [`node_secrets`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecretRef {
    /// Secret namespace.
    pub namespace: String,
    /// Secret name.
    pub name: String,
}

impl SecretRef {
    /// The reference of `r`.
    #[must_use]
    pub fn of(r: &v1::SecretReference) -> Self {
        Self {
            namespace: r.namespace.clone(),
            name: r.name.clone(),
        }
    }
}

/// Why the PV's required `nodeAffinity` does not admit `node_name` right
/// now (`Ok(None)`: no required affinity, or it matches the Node's current
/// labels and name).
///
/// # Errors
/// [`ErrorKind::Api`] for non-404 failures reading the Node.
pub async fn node_affinity_hold<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pv_name: &str,
    pv: &v1::PersistentVolume,
    node_name: &str,
) -> Result<Option<String>> {
    let required = pv
        .spec
        .node_affinity
        .as_deref()
        .and_then(|a| a.required.as_deref());
    if required.is_none() {
        return Ok(None);
    }
    if node_name.is_empty() {
        return Ok(Some(format!(
            "persistentvolume {pv_name} has a required nodeAffinity and the pod has no \
             nodeName yet"
        )));
    }
    let node = match client
        .get_typed::<NodeObj>(
            ctx,
            NamespaceScope::Cluster,
            node_name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(n) => n.0,
        Err(e) if e.is_not_found() => {
            return Ok(Some(format!(
                "node {node_name} not found: cannot check the nodeAffinity of \
                 persistentvolume {pv_name}"
            )));
        }
        Err(e) => return Err(Error::api("get node", e)),
    };
    let empty = BTreeMap::new();
    let labels = node.metadata.labels.as_ref().unwrap_or(&empty);
    if rk_volume_binding::pv_node_affinity_matches(pv, labels, node_name) {
        Ok(None)
    } else {
        Ok(Some(format!(
            "volume node affinity check failed: persistentvolume {pv_name} nodeAffinity \
             does not match node {node_name} (current labels)"
        )))
    }
}

/// The Secret data of `reference` (`field` is `nodeStageSecretRef` or
/// `nodePublishSecretRef`); empty without a reference. `Ok(Err(why))`:
/// the reference cannot be resolved yet (the pod is held and retried).
/// No message ever carries a value.
///
/// # Errors
/// [`ErrorKind::Api`] for non-404 failures reading the Secret.
pub async fn node_secrets<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pv_name: &str,
    field: &str,
    reference: Option<&v1::SecretReference>,
) -> Result<std::result::Result<CsiSecrets, String>> {
    let Some(r) = reference else {
        return Ok(Ok(CsiSecrets::default()));
    };
    let what = format!(
        "{field} {}/{} of persistentvolume {pv_name}",
        r.namespace, r.name
    );
    if r.name.is_empty() || r.namespace.is_empty() {
        return Ok(Err(format!("{what}: name and namespace are required")));
    }
    let secret = match client
        .get_typed::<SecretObj>(
            ctx,
            NamespaceScope::namespaced(&r.namespace),
            &r.name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(s) => s.0,
        Err(e) if e.is_not_found() => return Ok(Err(format!("{what}: secret not found"))),
        Err(e) => return Err(Error::api(&format!("get {what}"), e)),
    };
    let mut out = BTreeMap::new();
    for (k, v) in secret.data.unwrap_or_default() {
        match String::from_utf8(v.unwrap_or_default()) {
            Ok(s) => {
                out.insert(k, s);
            }
            Err(_) => return Ok(Err(format!("{what}: value of key {k:?} is not UTF-8"))),
        }
    }
    for (k, v) in secret.string_data.unwrap_or_default() {
        out.insert(k, v);
    }
    Ok(Ok(CsiSecrets(out)))
}

/// CSI/gRPC `RESOURCE_EXHAUSTED` error code written into
/// `VolumeAttachment.status.attachError.errorCode`.
pub(crate) const RESOURCE_EXHAUSTED_ERROR_CODE: i32 = 8;

/// Whether `status` is a `VolumeAttachment` rejected for
/// `RESOURCE_EXHAUSTED` on a driver whose `CSIDriver` opts into periodic
/// allocatable refresh (`nodeAllocatableUpdatePeriodSeconds >= 10`). The pod
/// is then rejected (`VolumeAttachmentLimitExceeded`) instead of waiting.
#[must_use]
pub(crate) fn attach_limit_exceeded_message(
    status: &rk_api_storage::VolumeAttachmentStatus,
    driver: Option<&CSIDriver>,
    va_name: &str,
    pv_name: &str,
) -> Option<String> {
    if status.attached {
        return None;
    }
    let err = status.attach_error.as_deref()?;
    if err.error_code != Some(RESOURCE_EXHAUSTED_ERROR_CODE) {
        return None;
    }
    let period = driver.and_then(|d| d.spec.node_allocatable_update_period_seconds)?;
    if period < 10 {
        return None;
    }
    let base = format!(
        "Node has reached its volume attachment limit, rejecting pod: volumeattachment {va_name} \
         for persistentvolume {pv_name}"
    );
    if err.message.is_empty() {
        Some(base)
    } else {
        Some(format!("{base}: {}", err.message))
    }
}

/// The first claim of `sources` rejected for exceeding the node's volume
/// attachment limit, as `(claim, message)`.
#[must_use]
pub(crate) fn claim_attach_limit_exceeded(
    sources: &crate::volumes::VolumeSources,
) -> Option<(String, String)> {
    sources.claims.iter().find_map(|(claim, src)| match src {
        crate::volumes::ClaimSource::AttachLimitExceeded(msg) => Some((claim.clone(), msg.clone())),
        _ => None,
    })
}

/// `CSIDriver.spec.fsGroupPolicy` (empty when the driver object or the
/// field is missing: upstream defaults both to `ReadWriteOnceWithFSType`).
#[must_use]
pub fn driver_fs_group_policy(driver: Option<&CSIDriver>) -> String {
    driver
        .and_then(|d| d.spec.fs_group_policy.clone())
        .unwrap_or_default()
}

/// The CSI volume the **current** bound PV `pv` (already read) stands for,
/// derived exactly like the kubelet's claim resolution
/// ([`crate::volumes::claim_source`], plus the `CSIDriver`
/// `fsGroupPolicy` of a CSI PV), for a CSI host to re-check right before a
/// node operation. `Ok(Err(why))`: the PV no longer yields a CSI volume
/// (e.g. an adopted local-path PV left `Retain`), so the operation must be
/// held.
///
/// # Errors
/// [`ErrorKind::Api`] for non-404 `CSIDriver` read failures.
pub async fn operation_csi_volume<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    pv_name: &str,
    pv: &v1::PersistentVolume,
) -> Result<std::result::Result<crate::volumes::CsiVolume, String>> {
    let mut csi = match crate::volumes::claim_source(pv_name, pv) {
        crate::volumes::ClaimSource::Csi(c) => *c,
        crate::volumes::ClaimSource::Pending(why)
        | crate::volumes::ClaimSource::Unsupported(why)
        | crate::volumes::ClaimSource::AttachLimitExceeded(why) => return Ok(Err(why)),
        crate::volumes::ClaimSource::HostPath { .. }
        | crate::volumes::ClaimSource::Local { .. }
        | crate::volumes::ClaimSource::Nfs(_)
        | crate::volumes::ClaimSource::Iscsi(_)
        | crate::volumes::ClaimSource::Flex(_) => {
            return Ok(Err(format!(
                "persistentvolume {pv_name} is no longer a CSI or adopted local-path volume"
            )));
        }
    };
    if pv.spec.persistent_volume_source.csi.is_some() {
        let driver = match client
            .get_typed::<crate::api::CsiDriverObj>(
                ctx,
                NamespaceScope::Cluster,
                &csi.driver,
                &GetOptions::default(),
            )
            .await
        {
            Ok(d) => Some(d.0),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(Error::api("get csidriver", e)),
        };
        csi.fs_group_policy = driver_fs_group_policy(driver.as_ref());
    }
    Ok(Ok(csi))
}

/// [`crate::volumes::CsiVolume::fs_group_policy`] of an adopted `local` PV:
/// upstream `pkg/volume/local` semantics (ownership applied by the first,
/// unshared writable mount only). Never a valid `CSIDriver` value.
pub const LOCAL_VOLUME_FS_GROUP_POLICY: &str = "rustkube.io/local-volume";

/// Whether some init, regular or ephemeral container of `pod` lists volume
/// `name` in `volumeMounts` or `volumeDevices`.
pub(crate) fn volume_used(pod: &v1::Pod, name: &str) -> bool {
    let (mounts, devices) = volume_uses(pod, name);
    mounts || devices
}

/// Whether some container of `pod` lists volume `name` in
/// `volumeMounts` (`.0`) / `volumeDevices` (`.1`).
fn volume_uses(pod: &v1::Pod, name: &str) -> (bool, bool) {
    let mut mounts = false;
    let mut devices = false;
    let mut add = |m: &[v1::VolumeMount], d: &[v1::VolumeDevice]| {
        mounts |= m.iter().any(|x| x.name == name);
        devices |= d.iter().any(|x| x.name == name);
    };
    for c in &pod.spec.init_containers {
        add(&c.volume_mounts, &c.volume_devices);
    }
    for c in pod.spec.containers.iter().flatten() {
        add(&c.volume_mounts, &c.volume_devices);
    }
    for ec in &pod.spec.ephemeral_containers {
        let c = &ec.ephemeral_container_common;
        add(&c.volume_mounts, &c.volume_devices);
    }
    (mounts, devices)
}

/// Upstream `desiredStateOfWorldPopulator` volume-mode check for the claim
/// volume `name` resolved to `volumeMode: Block` (`block`) or `Filesystem`:
/// a `Block` claim must be used through `volumeDevices` and only through
/// them; a `Filesystem` claim may not be listed in `volumeDevices`.
///
/// # Errors
/// [`ErrorKind::Unsupported`] for mismatched usage.
pub(crate) fn check_claim_volume_mode(
    pod: &v1::Pod,
    name: &str,
    source: &str,
    block: bool,
) -> Result<()> {
    let (mounts, devices) = volume_uses(pod, name);
    if block && mounts {
        return Err(err(
            ErrorKind::Unsupported,
            format!(
                "volume {name:?} ({source}) has volumeMode Block, but is specified in \
                 volumeMounts"
            ),
        ));
    }
    if !block && devices {
        return Err(err(
            ErrorKind::Unsupported,
            format!(
                "volume {name:?} ({source}) has volumeMode Filesystem, but is specified \
                 in volumeDevices"
            ),
        ));
    }
    Ok(())
}

/// Names of pod CSI volumes (`pod.spec.volumes[].name`) that must be held in
/// the CSI volume manager because their resolution failed or is pending
/// (PR52-A2-04-R4-01, PR52-A2-04-R4-02).
#[must_use]
pub fn held_csi_volume_names(
    pod: &v1::Pod,
    sources: &crate::volumes::VolumeSources,
) -> std::collections::BTreeSet<String> {
    use crate::volumes::{ClaimSource, InlineCsiSource, volume_claim};
    let mut held = std::collections::BTreeSet::new();
    for vol in &pod.spec.volumes {
        if !volume_used(pod, &vol.name) {
            continue;
        }
        if let Some((claim, _)) = volume_claim(pod, vol) {
            let ready = matches!(
                sources.claims.get(&claim),
                Some(ClaimSource::Csi(v)) if !v.refresh_held
            ) || matches!(
                sources.claims.get(&claim),
                Some(
                    ClaimSource::HostPath { .. }
                        | ClaimSource::Local { .. }
                        | ClaimSource::Nfs(_)
                        | ClaimSource::Iscsi(_)
                        | ClaimSource::Flex(_)
                )
            );
            if !ready {
                held.insert(vol.name.clone());
            }
        } else if vol.volume_source.csi.is_some()
            && !matches!(
                sources.inline_csi.get(&vol.name),
                Some(InlineCsiSource::Ready(v)) if !v.refresh_held
            )
        {
            held.insert(vol.name.clone());
        }
    }
    held
}

/// Claims and inline CSI volumes of `pod` that must wait (resolution pending
/// or unsupported), as `(volume name, why)`: `plan_volumes` refuses the pod
/// while any is left.
#[must_use]
pub fn waiting_claims(
    pod: &v1::Pod,
    sources: &crate::volumes::VolumeSources,
) -> Vec<(String, String)> {
    use crate::volumes::{ClaimSource, InlineCsiSource, volume_claim};
    pod.spec
        .volumes
        .iter()
        .filter(|vol| volume_used(pod, &vol.name))
        .filter_map(|vol| {
            if let Some((claim, _)) = volume_claim(pod, vol) {
                return match sources.claims.get(&claim) {
                    Some(
                        ClaimSource::Pending(why)
                        | ClaimSource::Unsupported(why)
                        | ClaimSource::AttachLimitExceeded(why),
                    ) => Some((vol.name.clone(), why.clone())),
                    None => Some((
                        vol.name.clone(),
                        format!("persistentvolumeclaim {claim} not resolved yet"),
                    )),
                    Some(_) => None,
                };
            }
            if vol.volume_source.csi.is_some() {
                return match sources.inline_csi.get(&vol.name) {
                    Some(InlineCsiSource::Pending(why)) => Some((vol.name.clone(), why.clone())),
                    None => Some((
                        vol.name.clone(),
                        format!("inline CSI volume {} not resolved yet", vol.name),
                    )),
                    Some(InlineCsiSource::Ready(_)) => None,
                };
            }
            None
        })
        .collect()
}

/// `NodePublishVolume` context key: pod name (`CSIDriver.spec.podInfoOnMount`).
pub const CSI_ATTR_POD_NAME: &str = "csi.storage.k8s.io/pod.name";
/// `NodePublishVolume` context key: pod namespace (`CSIDriver.spec.podInfoOnMount`).
pub const CSI_ATTR_POD_NAMESPACE: &str = "csi.storage.k8s.io/pod.namespace";
/// `NodePublishVolume` context key: pod UID (`CSIDriver.spec.podInfoOnMount`).
pub const CSI_ATTR_POD_UID: &str = "csi.storage.k8s.io/pod.uid";
/// `NodePublishVolume` context key: pod ServiceAccount name (`CSIDriver.spec.podInfoOnMount`).
pub const CSI_ATTR_SERVICE_ACCOUNT_NAME: &str = "csi.storage.k8s.io/serviceAccount.name";
/// `NodePublishVolume` context key: `"true"` for inline ephemeral, `"false"` for persistent.
pub const CSI_ATTR_EPHEMERAL: &str = "csi.storage.k8s.io/ephemeral";
/// `NodePublishVolume` context (or secrets when `serviceAccountTokenInSecrets: true`) key
/// carrying JSON-encoded bound ServiceAccount tokens (`CSIDriver.spec.tokenRequests`).
pub const CSI_ATTR_SERVICE_ACCOUNT_TOKENS: &str = "csi.storage.k8s.io/serviceAccount.tokens";
/// Upstream default `expirationSeconds` for `CSIDriver.spec.tokenRequests` (1 hour).
pub const CSI_TOKEN_DEFAULT_EXPIRATION_SECONDS: i64 = 3600;

impl core::fmt::Debug for crate::volumes::CsiVolume {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        struct RedactedAttrs<'a>(&'a BTreeMap<String, String>);
        impl core::fmt::Debug for RedactedAttrs<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let mut m = f.debug_map();
                for (k, v) in self.0 {
                    if k == CSI_ATTR_SERVICE_ACCOUNT_TOKENS {
                        m.entry(k, &"[REDACTED]");
                    } else {
                        m.entry(k, v);
                    }
                }
                m.finish()
            }
        }
        f.debug_struct("CsiVolume")
            .field("pv_name", &self.pv_name)
            .field("driver", &self.driver)
            .field("volume_handle", &self.volume_handle)
            .field("read_only", &self.read_only)
            .field("fs_type", &self.fs_type)
            .field("volume_attributes", &RedactedAttrs(&self.volume_attributes))
            .field(
                "publish_attributes",
                &RedactedAttrs(&self.publish_attributes),
            )
            .field("access_modes", &self.access_modes)
            .field("mount_options", &self.mount_options)
            .field("publish_context", &self.publish_context)
            .field("block", &self.block)
            .field("pvc_uid", &self.pvc_uid)
            .field("pv_uid", &self.pv_uid)
            .field("ephemeral", &self.ephemeral)
            .field("publish_secrets_len", &self.publish_secrets.len())
            .field("node_stage_secret_ref", &self.node_stage_secret_ref)
            .field("node_publish_secret_ref", &self.node_publish_secret_ref)
            .field("fs_group_policy", &self.fs_group_policy)
            .field("fs_group", &self.fs_group)
            .field("fs_group_change_policy", &self.fs_group_change_policy)
            .field("requires_republish", &self.requires_republish)
            .field("republish_generation", &self.republish_generation)
            .field("refresh_held", &self.refresh_held)
            .field("adopted_local", &self.adopted_local)
            .field("runtime_use", &self.runtime_use)
            .finish()
    }
}

/// Upstream `v1.MountOptionAnnotation` (`pkg/apis/core/types.go`): legacy
/// comma-separated mount options annotation honoured by `MountOptionFromSpec`
/// ahead of `pv.spec.mountOptions` (used e.g. by `sig-storage/nfs-provisioner`
/// when `StorageClass.mountOptions` is unset).
pub(crate) const MOUNT_OPTION_ANNOTATION: &str = "volume.beta.kubernetes.io/mount-options";

/// Resolves a PV's effective mount options, matching upstream
/// `pkg/volume/util/util.go` `MountOptionFromSpec`: the legacy
/// `volume.beta.kubernetes.io/mount-options` annotation takes precedence over
/// `pv.spec.mountOptions` when present, splitting on `,` and dropping empty
/// entries.
#[must_use]
pub(crate) fn pv_mount_options(pv: &v1::PersistentVolume) -> Vec<String> {
    if let Some(mo) = pv
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(MOUNT_OPTION_ANNOTATION))
    {
        return mo
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    pv.spec
        .mount_options
        .iter()
        .filter(|s| !s.is_empty())
        .cloned()
        .collect()
}

/// Upstream `v1.BetaStorageAnnotation` / `util.VolumeGidAnnotationKey`:
/// supplementary GID added to containers of pods using a bound PV.
pub const VOLUME_GID_ANNOTATION: &str = "pv.beta.kubernetes.io/gid";

/// Parses the bound PV's `pv.beta.kubernetes.io/gid` annotation into a POSIX
/// supplementary GID, matching upstream `pkg/volume/util/util.go`.
/// Malformed or out-of-range values return `None` (ignored with no pod abort).
#[must_use]
pub fn pv_volume_gid(pv: &v1::PersistentVolume) -> Option<u32> {
    pv.metadata
        .annotations
        .as_ref()?
        .get(VOLUME_GID_ANNOTATION)?
        .parse::<u32>()
        .ok()
}

/// Records `pv.beta.kubernetes.io/gid` (if present and valid) under `claim`.
pub(crate) fn record_claim_gid(
    claim_gids: &mut std::collections::BTreeMap<String, u32>,
    claim: &str,
    pv: &v1::PersistentVolume,
) {
    if let Some(gid) = pv_volume_gid(pv) {
        claim_gids.insert(claim.to_owned(), gid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csi_secrets_debug_never_prints_values() {
        let s = CsiSecrets(BTreeMap::from([(
            "password".to_owned(),
            "hunter2-value".to_owned(),
        )]));
        let shown = format!("{s:?}");
        assert!(shown.contains("password"), "{shown}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    fn pod_using(mounts: &[&str], devices: &[&str]) -> v1::Pod {
        let mut pod = v1::Pod::default();
        pod.spec.containers = Some(vec![v1::Container {
            name: "c".to_owned(),
            volume_mounts: mounts
                .iter()
                .map(|n| v1::VolumeMount {
                    name: (*n).to_owned(),
                    mount_path: format!("/{n}"),
                    ..v1::VolumeMount::default()
                })
                .collect(),
            volume_devices: devices
                .iter()
                .map(|n| v1::VolumeDevice {
                    name: (*n).to_owned(),
                    device_path: format!("/dev/{n}"),
                })
                .collect(),
            ..v1::Container::default()
        }]);
        pod
    }

    #[test]
    fn volume_mode_matches_usage() {
        let fs = pod_using(&["data"], &[]);
        check_claim_volume_mode(&fs, "data", "persistentvolume pv", false)
            .expect("filesystem mount");
        let e = check_claim_volume_mode(&fs, "data", "persistentvolume pv", true)
            .expect_err("block mount");
        assert_eq!(e.kind(), ErrorKind::Unsupported);
        assert!(e.detail().contains("volumeMode Block"), "{e}");
        assert!(e.detail().contains("specified in volumeMounts"), "{e}");
        let dev = pod_using(&[], &["data"]);
        check_claim_volume_mode(&dev, "data", "persistentvolume pv", true)
            .expect("block volumeDevices");
        let e = check_claim_volume_mode(&dev, "data", "persistentvolume pv", false)
            .expect_err("fs device");
        assert_eq!(e.kind(), ErrorKind::Unsupported);
        assert!(e.detail().contains("volumeMode Filesystem"), "{e}");
        assert!(e.detail().contains("specified in volumeDevices"), "{e}");
    }

    #[test]
    fn pv_mount_options_honours_beta_annotation_over_spec() {
        let mut pv = v1::PersistentVolume::default();
        pv.spec.mount_options = vec!["hard".to_owned(), String::new(), "vers=4.1".to_owned()];
        assert_eq!(pv_mount_options(&pv), vec!["hard", "vers=4.1"]);

        pv.metadata.annotations = Some(BTreeMap::from([(
            MOUNT_OPTION_ANNOTATION.to_owned(),
            "vers=4.0,,nolock".to_owned(),
        )]));
        assert_eq!(pv_mount_options(&pv), vec!["vers=4.0", "nolock"]);

        // Upstream MountOptionFromSpec: presence of the beta annotation (even empty)
        // takes precedence over spec.mountOptions.
        pv.metadata.annotations = Some(BTreeMap::from([(
            MOUNT_OPTION_ANNOTATION.to_owned(),
            String::new(),
        )]));
        assert!(pv_mount_options(&pv).is_empty());
    }
}
