//! Kubelet in-tree `iscsi` volumes (`spec.volumes[].iscsi` and
//! `persistentVolume.spec.iscsi`, upstream `pkg/volume/iscsi`): what a pod
//! asks for, checked before any command runs.
//!
//! The Linux side is split in two: `volumes_iscsi_session` logs in to the
//! target and finds the disk, `volumes_iscsi_mount` mounts the disk (or hands
//! it over as a raw block device) and undoes both once no pod uses it.

use std::collections::BTreeMap;

use rk_api_core::core_v1 as v1;
use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient};
use rk_projected::SecretData;
use rk_volume_binding::{iscsi_unique_volume_name, single_node_volume};

use crate::api::NodeObj;
use crate::csi_claim::{CsiSecrets, SecretRef};
use crate::error::{Error, ErrorKind, Result, err};
use crate::volumes::{ClaimSource, VolumeKind};

/// Port of a target portal that names none.
const DEFAULT_PORT: &str = "3260";
const NO_SECRET_REF: &str = "chapAuthDiscovery / chapAuthSession need a secretRef";

/// A planned `iscsi` volume (inline or bound to an `iscsi` PV).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IscsiVolume {
    /// Bound PV name (empty for an inline volume).
    pub pv_name: String,
    /// `targetPortal` followed by `portals`, each with a port and none twice.
    pub portals: Vec<String>,
    /// Target name.
    pub iqn: String,
    /// Logical unit number.
    pub lun: i32,
    /// `iscsiInterface`: the initiator interface to log in through.
    pub iface: String,
    /// `initiatorName` (empty: the node's own).
    pub initiator: String,
    /// `fsType` (empty: probe / default `ext4`).
    pub fs_type: String,
    /// `spec.volumeMode == "Block"`.
    pub block: bool,
    /// `readOnly` of the volume source: the disk itself is mounted read-only.
    pub source_read_only: bool,
    /// Every mount of the volume in the pod is read-only.
    pub read_only: bool,
    /// `pv.spec.mountOptions`.
    pub mount_options: Vec<String>,
    /// Pod `securityContext.fsGroup`.
    pub fs_group: Option<u32>,
    /// Pod `securityContext.fsGroupChangePolicy`.
    pub fs_group_change_policy: String,
    /// `chapAuthDiscovery`.
    pub chap_discovery: bool,
    /// `chapAuthSession`.
    pub chap_session: bool,
    /// The CHAP Secret of a PV (an inline volume reads the pod's namespace).
    pub secret_ref: Option<SecretRef>,
    /// CHAP credentials (`Debug` prints the keys only).
    pub secrets: CsiSecrets,
    /// Why the CHAP credentials are missing. It only fails a volume that has
    /// to log in: a running pod keeps the session it already has.
    pub secrets_error: String,
    /// Its name in `Node.status.volumesInUse` and `volumesAttached`.
    pub unique_name: String,
    /// Why this node may not use the volume yet (empty: it may). Like
    /// [`Self::secrets_error`], it never concerns a pod that has the volume.
    pub not_attached: String,
}

impl IscsiVolume {
    /// Whether logging in needs credentials.
    #[must_use]
    pub const fn uses_chap(&self) -> bool {
        self.chap_discovery || self.chap_session
    }
}

fn iscsi_err(what: impl Into<String>) -> Error {
    err(ErrorKind::Volume, what.into())
}

/// `portal` with its port: `iscsiadm` and the kernel both name a portal by
/// address and port.
#[must_use]
pub(crate) fn with_port(portal: &str) -> String {
    let portal = portal.trim();
    if portal.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{portal}]:{DEFAULT_PORT}")
    } else if portal.ends_with(']') || !portal.contains(':') {
        format!("{portal}:{DEFAULT_PORT}")
    } else {
        portal.to_owned()
    }
}

fn portals(target_portal: &str, more: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(more.len().saturating_add(1));
    for portal in core::iter::once(target_portal).chain(more.iter().map(String::as_str)) {
        if portal.trim().is_empty() {
            continue;
        }
        let portal = with_port(portal);
        if !out.contains(&portal) {
            out.push(portal);
        }
    }
    out
}

fn or_default(iface: &str) -> String {
    if iface.is_empty() { "default" } else { iface }.to_owned()
}

/// Whether `s` is safe as one `iscsiadm` / `mount` argument: not empty, not
/// an option, and only bytes `allowed` admits.
fn plain(s: &str, allowed: impl Fn(u8) -> bool) -> bool {
    !s.is_empty() && !s.starts_with('-') && s.bytes().all(allowed)
}

fn name_byte(b: u8) -> bool {
    b.is_ascii_graphic()
}

/// Rejects anything that could turn a field into another command option or
/// another field of the marker file. The API server validates most of this;
/// the kubelet does not rely on it.
///
/// # Errors
/// [`ErrorKind::Volume`] naming the field.
pub(crate) fn validate(iv: &IscsiVolume, name: &str) -> Result<()> {
    let bad = |field: &str, value: &str| {
        Err(iscsi_err(format!(
            "iSCSI volume {name:?}: invalid {field} {value:?}"
        )))
    };
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return bad("name", name);
    }
    if iv.portals.is_empty() {
        return bad("targetPortal", "");
    }
    for p in &iv.portals {
        if !plain(p, |b| b.is_ascii_alphanumeric() || b".:-[]_%".contains(&b)) {
            return bad("target portal", p);
        }
    }
    if iv.iqn.len() > 223 || !plain(&iv.iqn, name_byte) {
        return bad("iqn", &iv.iqn);
    }
    if iv.lun < 0 {
        return bad("lun", &iv.lun.to_string());
    }
    if !plain(&iv.iface, |b| name_byte(b) && b != b'/' && b != b',') {
        return bad("iscsiInterface", &iv.iface);
    }
    if !iv.initiator.is_empty() && !plain(&iv.initiator, name_byte) {
        return bad("initiatorName", &iv.initiator);
    }
    if !iv.fs_type.is_empty()
        && !plain(&iv.fs_type, |b| {
            b.is_ascii_alphanumeric() || b"._-".contains(&b)
        })
    {
        return bad("fsType", &iv.fs_type);
    }
    for opt in &iv.mount_options {
        if !plain(opt, |b| name_byte(b) && b != b',') {
            return bad("mount option", opt);
        }
    }
    Ok(())
}

/// The [`ClaimSource`] of a `PersistentVolume` backed by `spec.iscsi`. Its
/// credentials are read separately ([`resolve_secrets`]).
pub(crate) fn iscsi_claim(
    pv_name: &str,
    pv: &v1::PersistentVolume,
    src: &v1::ISCSIPersistentVolumeSource,
) -> ClaimSource {
    ClaimSource::Iscsi(Box::new(IscsiVolume {
        pv_name: pv_name.to_owned(),
        portals: portals(&src.target_portal, &src.portals),
        iqn: src.iqn.clone(),
        lun: src.lun,
        iface: or_default(&src.iscsi_interface),
        initiator: src.initiator_name.clone().unwrap_or_default(),
        fs_type: src.fs_type.clone(),
        block: pv.spec.volume_mode.as_deref() == Some("Block"),
        source_read_only: src.read_only,
        read_only: src.read_only,
        mount_options: crate::csi_claim::pv_mount_options(pv),
        chap_discovery: src.chap_auth_discovery,
        chap_session: src.chap_auth_session,
        secret_ref: src.secret_ref.as_deref().map(SecretRef::of),
        unique_name: iscsi_unique_volume_name(&src.target_portal, &src.iqn, src.lun),
        ..IscsiVolume::default()
    }))
}

/// Fills in what the API server knows about the volume of an `iscsi` PV: its
/// credentials, and whether the attach/detach controller lets `node` use it.
pub(crate) async fn resolve<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    claim_namespace: &str,
    node: &str,
    pv: &v1::PersistentVolume,
    iv: &mut IscsiVolume,
) {
    resolve_secrets(client, ctx, claim_namespace, iv).await;
    if single_node_volume(pv) {
        iv.not_attached = match client
            .get_typed::<NodeObj>(ctx, NamespaceScope::Cluster, node, &GetOptions::default())
            .await
        {
            Ok(n) => attach_wait(&n, &iv.unique_name).to_owned(),
            Err(e) => format!("read node {node}: {e}"),
        };
    }
}

/// Why `node` may not use the single-node volume `name` yet. Both lists must
/// name it in **one** version of the node: the controller withdraws a volume
/// only from the version that does not list it in `volumesInUse`.
fn attach_wait(node: &v1::Node, name: &str) -> &'static str {
    if !node.status.volumes_in_use.iter().any(|v| v == name) {
        "this node has not reported it in use yet"
    } else if !node.status.volumes_attached.iter().any(|v| v.name == name) {
        "waiting for the attach/detach controller; another node may still use the volume"
    } else {
        ""
    }
}

/// Reads the CHAP Secret of an `iscsi` PV; a reference without a namespace
/// means the claim's (upstream `getISCSISecretNameAndNamespace`). A failure is
/// kept in [`IscsiVolume::secrets_error`].
async fn resolve_secrets<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    claim_namespace: &str,
    iv: &mut IscsiVolume,
) {
    if !iv.uses_chap() {
        return;
    }
    let Some(r) = &iv.secret_ref else {
        NO_SECRET_REF.clone_into(&mut iv.secrets_error);
        return;
    };
    let reference = v1::SecretReference {
        name: r.name.clone(),
        namespace: if r.namespace.is_empty() {
            claim_namespace.to_owned()
        } else {
            r.namespace.clone()
        },
    };
    let read =
        crate::csi_claim::node_secrets(client, ctx, &iv.pv_name, "secretRef", Some(&reference))
            .await;
    match read {
        Ok(Ok(secrets)) => iv.secrets = secrets,
        Ok(Err(why)) => iv.secrets_error = why,
        Err(e) => e.detail().clone_into(&mut iv.secrets_error),
    }
}

/// The CHAP Secret name of an inline volume that uses one.
pub(crate) fn inline_secret(src: &v1::ISCSIVolumeSource) -> Option<String> {
    if !src.chap_auth_discovery && !src.chap_auth_session {
        return None;
    }
    src.secret_ref
        .as_deref()
        .map(|r| r.name.clone())
        .filter(|n| !n.is_empty())
}

fn set_inline_secrets(
    iv: &mut IscsiVolume,
    name: Option<String>,
    secrets: &BTreeMap<String, Option<SecretData>>,
) {
    let Some(name) = name else {
        NO_SECRET_REF.clone_into(&mut iv.secrets_error);
        return;
    };
    let Some(Some(data)) = secrets.get(&name) else {
        iv.secrets_error = format!("secret {name:?} not found");
        return;
    };
    for (key, value) in &data.data {
        if let Ok(text) = core::str::from_utf8(value) {
            iv.secrets.0.insert(key.clone(), text.to_owned());
        } else {
            iv.secrets_error = format!("secret {name:?}: value of key {key:?} is not UTF-8");
        }
    }
}

/// Plans a claim bound to an `iscsi` PV after the upstream volume-mode check.
pub(crate) fn plan_claim(
    pod: &v1::Pod,
    name: &str,
    iv: &IscsiVolume,
    claim_read_only: bool,
    fs_group: Option<u32>,
    fs_group_change_policy: String,
) -> Result<VolumeKind> {
    let source = format!("persistentvolume {}", iv.pv_name);
    crate::csi_claim::check_claim_volume_mode(pod, name, &source, iv.block)?;
    let mut planned = iv.clone();
    planned.read_only |= claim_read_only;
    planned.fs_group = fs_group;
    planned.fs_group_change_policy = fs_group_change_policy;
    validate(&planned, name)?;
    Ok(VolumeKind::Iscsi(Box::new(planned)))
}

/// Plans an inline `spec.volumes[].iscsi` volume. `secrets` holds the Secrets
/// of the pod's namespace that the pod refers to ([`inline_secret`]).
pub(crate) fn plan_inline(
    pod: &v1::Pod,
    name: &str,
    src: &v1::ISCSIVolumeSource,
    secrets: &BTreeMap<String, Option<SecretData>>,
    fs_group: Option<u32>,
    fs_group_change_policy: String,
) -> Result<VolumeKind> {
    let source = format!("iscsi volume {name}");
    crate::csi_claim::check_claim_volume_mode(pod, name, &source, false)?;
    let mut planned = IscsiVolume {
        portals: portals(&src.target_portal, &src.portals),
        iqn: src.iqn.clone(),
        lun: src.lun,
        iface: or_default(&src.iscsi_interface),
        initiator: src.initiator_name.clone().unwrap_or_default(),
        fs_type: src.fs_type.clone(),
        source_read_only: src.read_only,
        read_only: src.read_only,
        fs_group,
        fs_group_change_policy,
        chap_discovery: src.chap_auth_discovery,
        chap_session: src.chap_auth_session,
        unique_name: iscsi_unique_volume_name(&src.target_portal, &src.iqn, src.lun),
        ..IscsiVolume::default()
    };
    if planned.uses_chap() {
        set_inline_secrets(&mut planned, inline_secret(src), secrets);
    }
    validate(&planned, name)?;
    Ok(VolumeKind::Iscsi(Box::new(planned)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> v1::ISCSIVolumeSource {
        v1::ISCSIVolumeSource {
            target_portal: "10.0.0.1".to_owned(),
            iqn: "iqn.2003-01.org.linux-iscsi.f21.x8664:sn.4b0aae584f7c".to_owned(),
            ..v1::ISCSIVolumeSource::default()
        }
    }

    fn planned(src: &v1::ISCSIVolumeSource, secret: Option<SecretData>) -> Result<IscsiVolume> {
        match plan_inline(
            &v1::Pod::default(),
            "data",
            src,
            &BTreeMap::from([("chap".to_owned(), secret)]),
            None,
            String::new(),
        )? {
            VolumeKind::Iscsi(iv) => Ok(*iv),
            other => panic!("unexpected plan {other:?}"),
        }
    }

    #[test]
    fn portals_get_the_default_port_once() {
        assert_eq!(with_port("10.0.0.1"), "10.0.0.1:3260");
        assert_eq!(with_port("10.0.0.1:3261"), "10.0.0.1:3261");
        assert_eq!(with_port("fd00::1"), "[fd00::1]:3260");
        assert_eq!(with_port("[fd00::1]"), "[fd00::1]:3260");
        assert_eq!(with_port("[fd00::1]:3261"), "[fd00::1]:3261");
        let more = ["10.0.0.1:3260".to_owned(), "10.0.0.2".to_owned()];
        assert_eq!(
            portals("10.0.0.1", &more),
            vec!["10.0.0.1:3260", "10.0.0.2:3260"]
        );
    }

    #[test]
    fn fields_that_could_become_options_are_refused() {
        let good = planned(&source(), None).expect("valid");
        assert_eq!(good.iface, "default");
        let cases: [fn(&mut v1::ISCSIVolumeSource); 8] = [
            |s| s.target_portal = String::new(),
            |s| s.target_portal = "--logout".to_owned(),
            |s| s.target_portal = "10.0.0.1 -o new".to_owned(),
            |s| s.iqn = "-T".to_owned(),
            |s| s.iqn = "iqn.x\0y".to_owned(),
            |s| s.lun = -1,
            |s| s.iscsi_interface = "../iface".to_owned(),
            |s| s.fs_type = "ext4 -o x".to_owned(),
        ];
        for (i, change) in cases.into_iter().enumerate() {
            let mut src = source();
            change(&mut src);
            assert!(planned(&src, None).is_err(), "case {i} must be refused");
        }
    }

    #[test]
    fn chap_credentials_stay_out_of_debug_output() {
        let mut src = source();
        src.chap_auth_session = true;
        src.secret_ref = Some(Box::new(v1::LocalObjectReference {
            name: "chap".to_owned(),
        }));
        assert_eq!(inline_secret(&src), Some("chap".to_owned()));
        let missing = planned(&src, None).expect("planned without its secret");
        assert!(missing.secrets_error.contains("chap"), "{missing:?}");

        let data = SecretData {
            data: BTreeMap::from([("node.session.auth.password".to_owned(), b"hunter2".to_vec())]),
        };
        let iv = planned(&src, Some(data)).expect("planned");
        assert!(iv.secrets_error.is_empty());
        assert_eq!(iv.secrets.0["node.session.auth.password"], "hunter2");
        assert!(!format!("{iv:?}").contains("hunter2"));
    }

    #[test]
    fn a_pv_keeps_its_mode_options_and_read_only() {
        let mut pv = v1::PersistentVolume::default();
        pv.spec.volume_mode = Some("Block".to_owned());
        pv.spec.mount_options = vec!["noatime".to_owned()];
        pv.spec.persistent_volume_source.iscsi = Some(Box::new(v1::ISCSIPersistentVolumeSource {
            target_portal: "10.0.0.1:3260".to_owned(),
            iqn: "iqn.2003-01.io.k8s:e2e.volume-1".to_owned(),
            lun: 2,
            read_only: true,
            ..v1::ISCSIPersistentVolumeSource::default()
        }));
        let ClaimSource::Iscsi(iv) = crate::volumes::claim_source("pv-1", &pv) else {
            panic!("expected an iSCSI claim");
        };
        assert!(iv.block && iv.read_only && iv.source_read_only);
        assert_eq!((iv.lun, iv.pv_name.as_str()), (2, "pv-1"));
        assert_eq!(iv.mount_options, vec!["noatime"]);
    }

    #[test]
    fn a_single_node_volume_needs_one_node_version_with_both_lists() {
        const NAME: &str = "kubernetes.io/iscsi/10.0.0.1:iqn.2003-01.io.k8s:x:0";
        let mut node = v1::Node::default();
        assert!(attach_wait(&node, NAME).contains("not reported"));
        node.status.volumes_attached = vec![v1::AttachedVolume {
            name: NAME.to_owned(),
            device_path: String::new(),
        }];
        assert!(attach_wait(&node, NAME).contains("not reported"));
        node.status.volumes_in_use = vec![NAME.to_owned()];
        assert_eq!(attach_wait(&node, NAME), "");
        node.status.volumes_attached.clear();
        assert!(attach_wait(&node, NAME).contains("another node"));
    }
}
