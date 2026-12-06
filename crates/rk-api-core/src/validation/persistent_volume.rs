//! `ValidatePersistentVolumeSpec` for **inline** volume specs
//! (`validateInlinePersistentVolumeSpec = true`), the mode
//! `storage.k8s.io` `VolumeAttachment.spec.source.inlineVolumeSpec` is
//! validated in (`pkg/apis/core/validation/validation.go`, v1.37.3).
//!
//! Inline rules: `csi` is required, `claimRef`, `capacity`, `nodeAffinity`
//! and `storageClassName` are forbidden, the reclaim policy may only be
//! `Retain`, the volume mode only `Filesystem`, access modes are required and
//! the CSI source is validated in full.
//!
//! Scope: of the non-CSI sources only `hostPath` and `local` get their
//! field-level rules; the other in-tree sources (always rejected inline,
//! because `csi` is required and at most one source may be set) are counted
//! for the `more than 1 volume type` rule but not validated field by field.

use rk_api_meta::validation::{
    ErrorList, FieldError, FieldPath, invalid_each, is_dns1123_subdomain, validate_dns1123_label,
    validate_dns1123_subdomain,
};

use crate::core_v1::{
    CSIPersistentVolumeSource, PersistentVolumeSource, PersistentVolumeSpec, SecretReference,
};

/// `sets.List(supportedAccessModes)`.
const ACCESS_MODES: [&str; 4] = [
    "ReadOnlyMany",
    "ReadWriteMany",
    "ReadWriteOnce",
    "ReadWriteOncePod",
];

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

const MORE_THAN_ONE: &str = "may not specify more than 1 volume type";
const INLINE: &str = "in the context of inline volumes";

/// `ValidateCSIDriverName`: required, at most 63 bytes, a DNS-1123
/// subdomain once lower-cased.
fn validate_csi_driver_name(name: &str, path: &FieldPath) -> ErrorList {
    if name.is_empty() {
        return FieldError::required(path, "").into();
    }
    let mut errs = ErrorList::new();
    if name.len() > 63 {
        errs.push(FieldError::too_long(path, 63));
    }
    errs.append(invalid_each(
        path,
        name,
        is_dns1123_subdomain(&name.to_lowercase()),
    ));
    errs
}

/// `validatePVSecretReference`.
fn validate_pv_secret_reference(r: &SecretReference, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if r.name.is_empty() {
        errs.push(FieldError::required(&path.child("name"), ""));
    } else {
        errs.append(validate_dns1123_subdomain(&r.name, &path.child("name")));
    }
    if r.namespace.is_empty() {
        errs.push(FieldError::required(&path.child("namespace"), ""));
    } else {
        errs.append(validate_dns1123_label(
            &r.namespace,
            &path.child("namespace"),
        ));
    }
    errs
}

/// `validateCSIPersistentVolumeSource`.
fn validate_csi_persistent_volume_source(
    csi: &CSIPersistentVolumeSource,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = validate_csi_driver_name(&csi.driver, &path.child("driver"));
    if csi.volume_handle.is_empty() {
        errs.push(FieldError::required(&path.child("volumeHandle"), ""));
    }
    for (r, name) in [
        (
            &csi.controller_publish_secret_ref,
            "controllerPublishSecretRef",
        ),
        (
            &csi.controller_expand_secret_ref,
            "controllerExpandSecretRef",
        ),
        (&csi.node_publish_secret_ref, "nodePublishSecretRef"),
        (&csi.node_expand_secret_ref, "nodeExpandSecretRef"),
    ] {
        if let Some(r) = r.as_deref() {
            errs.append(validate_pv_secret_reference(r, &path.child(name)));
        }
    }
    errs
}

/// `validatePathNoBacksteps`.
fn validate_path_no_backsteps(p: &str, path: &FieldPath) -> ErrorList {
    if p.split('/').any(|seg| seg == "..") {
        FieldError::invalid(path, p, "must not contain '..'").into()
    } else {
        ErrorList::new()
    }
}

/// The volume sources of `s` in upstream's check order, as
/// `(field name of the "more than 1" error, present)`. `flexVolume` is the
/// one source upstream counts without ever reporting it as an extra one.
fn sources_in_order(s: &PersistentVolumeSource) -> [(&'static str, bool); 22] {
    [
        ("hostPath", s.host_path.is_some()),
        ("gcePersistentDisk", s.gce_persistent_disk.is_some()),
        ("awsElasticBlockStore", s.aws_elastic_block_store.is_some()),
        ("glusterfs", s.glusterfs.is_some()),
        ("flocker", s.flocker.is_some()),
        ("nfs", s.nfs.is_some()),
        ("rbd", s.rbd.is_some()),
        ("quobyte", s.quobyte.is_some()),
        ("cephFS", s.cephfs.is_some()),
        ("iscsi", s.iscsi.is_some()),
        ("cinder", s.cinder.is_some()),
        ("fc", s.fc.is_some()),
        ("flexVolume", s.flex_volume.is_some()),
        ("azureFile", s.azure_file.is_some()),
        ("vsphereVolume", s.vsphere_volume.is_some()),
        ("photonPersistentDisk", s.photon_persistent_disk.is_some()),
        ("portworxVolume", s.portworx_volume.is_some()),
        ("azureDisk", s.azure_disk.is_some()),
        ("scaleIO", s.scale_io.is_some()),
        ("local", s.local.is_some()),
        ("storageos", s.storageos.is_some()),
        ("csi", s.csi.is_some()),
    ]
}

/// `ValidatePersistentVolumeSpec(spec, "", true, path, opts)` with the zero
/// `PersistentVolumeSpecValidationOptions` (what
/// `validateVolumeAttachmentSource` passes). Expects the nested defaults of
/// [`crate::defaults::apply_defaults_inline_persistent_volume_spec`].
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn validate_inline_persistent_volume_spec(
    spec: &PersistentVolumeSpec,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let src = &spec.persistent_volume_source;
    if spec.claim_ref.is_some() {
        errs.push(FieldError::forbidden(
            &path.child("claimRef"),
            format!("may not be specified {INLINE}"),
        ));
    }
    if spec.capacity.as_ref().is_some_and(|c| !c.is_empty()) {
        errs.push(FieldError::forbidden(
            &path.child("capacity"),
            format!("may not be specified {INLINE}"),
        ));
    }
    if src.csi.is_none() {
        errs.push(FieldError::required(
            &path.child("csi"),
            format!("has to be specified {INLINE}"),
        ));
    }

    let modes = path.child("accessModes");
    if spec.access_modes.is_empty() {
        errs.push(FieldError::required(&modes, ""));
    }
    let (mut rwop, mut other) = (false, false);
    for mode in &spec.access_modes {
        let supported = ACCESS_MODES.contains(&mode.as_str());
        if !supported {
            errs.push(FieldError::not_supported(
                &modes,
                mode.as_str(),
                &ACCESS_MODES,
            ));
        }
        if mode == "ReadWriteOncePod" {
            rwop = true;
        } else if supported {
            other = true;
        }
    }
    if rwop && other {
        errs.push(FieldError::forbidden(
            &modes,
            "may not use ReadWriteOncePod with other access modes",
        ));
    }

    if !spec.persistent_volume_reclaim_policy.is_empty()
        && spec.persistent_volume_reclaim_policy != "Retain"
    {
        errs.push(FieldError::forbidden(
            &path.child("persistentVolumeReclaimPolicy"),
            format!("may only be Retain {INLINE}"),
        ));
    }
    if spec.node_affinity.is_some() {
        errs.push(FieldError::forbidden(
            &path.child("nodeAffinity"),
            format!("may not be specified {INLINE}"),
        ));
    }

    let mut num_volumes = 0_usize;
    for (name, present) in sources_in_order(src) {
        if !present {
            continue;
        }
        if num_volumes > 0 && name != "flexVolume" {
            errs.push(FieldError::forbidden(&path.child(name), MORE_THAN_ONE));
            continue;
        }
        num_volumes += 1;
        match name {
            "hostPath" => {
                if let Some(h) = src.host_path.as_deref() {
                    let p = path.child("hostPath");
                    if h.path.is_empty() {
                        errs.push(FieldError::required(&p.child("path"), ""));
                    } else {
                        errs.append(validate_path_no_backsteps(&h.path, &p.child("path")));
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
            }
            "local" => {
                if let Some(l) = src.local.as_deref() {
                    let p = path.child("local").child("path");
                    if l.path.is_empty() {
                        errs.push(FieldError::required(&p, ""));
                    } else {
                        errs.append(validate_path_no_backsteps(&l.path, &p));
                    }
                }
                // Node affinity is forbidden inline, so it is never
                // "specified" here.
                errs.push(FieldError::required(
                    &path.child("nodeAffinity"),
                    "Local volume requires node affinity",
                ));
            }
            "csi" => {
                if let Some(csi) = src.csi.as_deref() {
                    errs.append(validate_csi_persistent_volume_source(
                        csi,
                        &path.child("csi"),
                    ));
                }
            }
            _ => {}
        }
    }
    if num_volumes == 0 {
        errs.push(FieldError::required(path, "must specify a volume type"));
    }

    if !spec.storage_class_name.is_empty() {
        errs.push(FieldError::forbidden(
            &path.child("storageClassName"),
            format!("may not be specified {INLINE}"),
        ));
    }
    if spec
        .volume_mode
        .as_deref()
        .is_some_and(|m| m != "Filesystem")
    {
        errs.push(FieldError::forbidden(
            &path.child("volumeMode"),
            format!("may not specify volumeMode other than Filesystem {INLINE}"),
        ));
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bodies(errs: &ErrorList) -> Vec<String> {
        errs.iter().map(ToString::to_string).collect()
    }

    fn csi_spec() -> PersistentVolumeSpec {
        let mut s = PersistentVolumeSpec {
            access_modes: vec!["ReadWriteOnce".to_owned()],
            ..Default::default()
        };
        s.persistent_volume_source.csi = Some(Box::new(CSIPersistentVolumeSource {
            driver: "csi.example.com".to_owned(),
            volume_handle: "vol-1".to_owned(),
            ..Default::default()
        }));
        s
    }

    #[test]
    fn empty_inline_spec_is_rejected_like_upstream() {
        let p = FieldPath::new("spec")
            .child("source")
            .child("inlineVolumeSpec");
        assert_eq!(
            bodies(&validate_inline_persistent_volume_spec(
                &PersistentVolumeSpec::default(),
                &p
            )),
            [
                "spec.source.inlineVolumeSpec.csi: Required value: has to be specified in the context of inline volumes",
                "spec.source.inlineVolumeSpec.accessModes: Required value",
                "spec.source.inlineVolumeSpec: Required value: must specify a volume type",
            ]
        );
        assert!(validate_inline_persistent_volume_spec(&csi_spec(), &p).is_empty());
    }

    #[test]
    fn inline_only_rules() {
        let p = FieldPath::new("s");
        let mut s = csi_spec();
        s.claim_ref = Some(Box::default());
        s.capacity = Some(
            [("storage".to_owned(), rk_api_meta::Quantity::default())]
                .into_iter()
                .collect(),
        );
        s.access_modes = vec![
            "ReadWriteOncePod".to_owned(),
            "ReadOnlyMany".to_owned(),
            "Bogus".to_owned(),
        ];
        s.persistent_volume_reclaim_policy = "Delete".to_owned();
        s.node_affinity = Some(Box::default());
        s.storage_class_name = "fast".to_owned();
        s.volume_mode = Some("Block".to_owned());
        s.persistent_volume_source.host_path = Some(Box::default());
        let csi = s.persistent_volume_source.csi.as_deref_mut().unwrap();
        csi.driver = "Bad_Driver".to_owned();
        assert_eq!(
            bodies(&validate_inline_persistent_volume_spec(&s, &p)),
            [
                "s.claimRef: Forbidden: may not be specified in the context of inline volumes",
                "s.capacity: Forbidden: may not be specified in the context of inline volumes",
                r#"s.accessModes: Unsupported value: "Bogus": supported values: "ReadOnlyMany", "ReadWriteMany", "ReadWriteOnce", "ReadWriteOncePod""#,
                "s.accessModes: Forbidden: may not use ReadWriteOncePod with other access modes",
                "s.persistentVolumeReclaimPolicy: Forbidden: may only be Retain in the context of inline volumes",
                "s.nodeAffinity: Forbidden: may not be specified in the context of inline volumes",
                "s.hostPath.path: Required value",
                "s.csi: Forbidden: may not specify more than 1 volume type",
                "s.storageClassName: Forbidden: may not be specified in the context of inline volumes",
                "s.volumeMode: Forbidden: may not specify volumeMode other than Filesystem in the context of inline volumes",
            ]
        );
    }

    #[test]
    fn csi_source_is_validated_in_full() {
        let p = FieldPath::new("s");
        let mut s = csi_spec();
        let csi = s.persistent_volume_source.csi.as_deref_mut().unwrap();
        csi.driver = String::new();
        csi.volume_handle = String::new();
        csi.node_publish_secret_ref = Some(Box::new(SecretReference {
            name: "Bad".to_owned(),
            namespace: String::new(),
        }));
        let got = bodies(&validate_inline_persistent_volume_spec(&s, &p));
        assert_eq!(got.len(), 4, "{got:?}");
        assert_eq!(got[0], "s.csi.driver: Required value");
        assert_eq!(got[1], "s.csi.volumeHandle: Required value");
        assert!(got[2].starts_with(r#"s.csi.nodePublishSecretRef.name: Invalid value: "Bad":"#));
        assert_eq!(
            got[3],
            "s.csi.nodePublishSecretRef.namespace: Required value"
        );
    }
}
