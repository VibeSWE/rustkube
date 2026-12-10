//! `PersistentVolume` validation: ports of
//! `k8s.io/kubernetes/pkg/apis/core/validation/validation.go:1958-2341` and
//! `k8s.io/kubernetes/pkg/volume/validation/pv_validation.go:31-60`
//! (Kubernetes v1.37.3).

use std::collections::BTreeMap;

use rk_api_meta::Quantity;
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, invalid_each, is_dns1123_label,
    is_valid_label_value, name_is_dns_subdomain, validate_label_name, validate_object_meta,
    validate_object_meta_update,
};

use crate::core_v1::{
    CSIPersistentVolumeSource, HostPathVolumeSource, LocalVolumeSource, NFSVolumeSource,
    NodeSelector, NodeSelectorRequirement, NodeSelectorTerm, PersistentVolume,
    PersistentVolumeSource, PersistentVolumeSpec, SecretReference, VolumeNodeAffinity,
};

const SUPPORTED_ACCESS_MODES: [&str; 4] = [
    "ReadOnlyMany",
    "ReadWriteMany",
    "ReadWriteOnce",
    "ReadWriteOncePod",
];

const SUPPORTED_RECLAIM_POLICIES: [&str; 3] = ["Delete", "Recycle", "Retain"];

const SUPPORTED_VOLUME_MODES: [&str; 2] = ["Block", "Filesystem"];

const SUPPORTED_HOST_PATH_TYPES: [&str; 8] = [
    "",
    "BlockDevice",
    "CharDevice",
    "Directory",
    "DirectoryOrCreate",
    "File",
    "FileOrCreate",
    "Socket",
];

/// `core.MountOptionAnnotation` (`pkg/apis/core/types.go`).
const MOUNT_OPTION_ANNOTATION: &str = "volume.beta.kubernetes.io/mount-options";

/// `PersistentVolumeSpecValidationOptions` (`validation.go:1975`).
#[derive(Clone, Copy, Debug)]
struct PvSpecOptions {
    allow_invalid_label_value_in_required_node_affinity: bool,
}

fn pv_validation_options(old: Option<&PersistentVolume>) -> PvSpecOptions {
    let allow_invalid = old
        .and_then(|o| o.spec.node_affinity.as_deref())
        .and_then(|na| na.required.as_deref())
        .and_then(|req| req.node_selector_terms.as_deref())
        .is_some_and(has_invalid_label_value_in_terms);
    PvSpecOptions {
        allow_invalid_label_value_in_required_node_affinity: allow_invalid,
    }
}

fn has_invalid_label_value_in_terms(terms: &[NodeSelectorTerm]) -> bool {
    terms.iter().any(|t| {
        t.match_expressions
            .iter()
            .any(|r| r.values.iter().any(|v| !is_valid_label_value(v).is_empty()))
    })
}

/// `ValidatePersistentVolume` (`pkg/apis/core/validation/validation.go:2288`)
/// and `volumevalidation.ValidatePersistentVolume`
/// (`pkg/volume/validation/pv_validation.go:31`).
#[must_use]
pub fn validate_persistent_volume(pv: &PersistentVolume) -> ErrorList {
    let opts = pv_validation_options(None);
    let mut errs = validate_object_meta(
        &pv.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_persistent_volume_spec(
        &pv.spec,
        &FieldPath::new("spec"),
        opts,
    ));
    errs.append(check_mount_option(pv));
    errs
}

/// `persistentvolumeStrategy.ValidateUpdate`
/// (`pkg/registry/core/persistentvolume/strategy.go:105-112`) +
/// `ValidatePersistentVolumeUpdate`
/// (`pkg/apis/core/validation/validation.go:2297-2332`).
#[must_use]
pub fn validate_persistent_volume_update(
    new: &PersistentVolume,
    old: &PersistentVolume,
) -> ErrorList {
    let opts = pv_validation_options(Some(old));
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_persistent_volume_spec(
        &new.spec,
        &FieldPath::new("spec"),
        opts,
    ));
    errs.append(check_mount_option(new));

    // `validation.go:2300-2311`: `PersistentVolumeSource` is immutable after
    // creation, except setting `csi.controllerExpandSecretRef` when it was
    // previously nil.
    let mut new_src = new.spec.persistent_volume_source.clone();
    if old
        .spec
        .persistent_volume_source
        .csi
        .as_deref()
        .is_some_and(|c| c.controller_expand_secret_ref.is_none())
    {
        if let Some(csi) = new_src.csi.as_deref_mut() {
            if csi.controller_expand_secret_ref.is_some() {
                csi.controller_expand_secret_ref = None;
            }
        }
    }
    if !pv_source_semantic_eq(&new_src, &old.spec.persistent_volume_source) {
        errs.push(FieldError::forbidden(
            &FieldPath::new("spec").child("persistentvolumesource"),
            "spec.persistentvolumesource is immutable after creation",
        ));
    }

    // `validation.go:2312`: `volumeMode` is immutable (upstream uses
    // `field.NewPath("volumeMode")`).
    if new.spec.volume_mode != old.spec.volume_mode {
        errs.push(FieldError::immutable(
            &FieldPath::new("volumeMode"),
            BadValue::opt_str(new.spec.volume_mode.as_deref()),
        ));
    }

    // `validation.go:2315-2318`: `MutablePVNodeAffinity` is Alpha (off at
    // v1.37.3; `kube_features.go:1864-1866`). Allow setting `nodeAffinity`
    // when previously unset, and allow beta-to-GA topology/os/arch label
    // upgrades (`validatePvNodeAffinity`, `validation.go:9701-9740`).
    if let Some(old_na) = old.spec.node_affinity.as_deref() {
        if !pv_node_affinity_eq(new.spec.node_affinity.as_deref(), old_na) {
            errs.push(FieldError::invalid(
                &FieldPath::new("nodeAffinity"),
                if new.spec.node_affinity.is_none() {
                    BadValue::Null
                } else {
                    BadValue::Omitted
                },
                "field is immutable, except for updating from beta label to GA",
            ));
        }
    }

    // `validation.go:2320-2329`: `VolumeAttributesClass` is GA and locked to
    // true in v1.37.3 (`kube_features.go:2266-2271`). Updating from non-nil
    // to nil is forbidden.
    if old.spec.volume_attributes_class_name.is_some()
        && new.spec.volume_attributes_class_name.is_none()
    {
        errs.push(FieldError::forbidden(
            &FieldPath::new("spec").child("volumeAttributesClassName"),
            "update from non-nil value to nil is forbidden",
        ));
    }

    errs
}

/// `ValidatePersistentVolumeSpec` (`validation.go:1991-2286`).
fn validate_persistent_volume_spec(
    spec: &PersistentVolumeSpec,
    path: &FieldPath,
    opts: PvSpecOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    errs.append(validate_pv_access_modes(
        &spec.access_modes,
        &path.child("accessModes"),
    ));
    errs.append(validate_pv_capacity(
        spec.capacity.as_ref(),
        &path.child("capacity"),
    ));

    // `persistentVolumeReclaimPolicy` (`validation.go:2041-2051`).
    if !spec.persistent_volume_reclaim_policy.is_empty()
        && !SUPPORTED_RECLAIM_POLICIES.contains(&spec.persistent_volume_reclaim_policy.as_str())
    {
        errs.push(FieldError::not_supported(
            &path.child("persistentVolumeReclaimPolicy"),
            spec.persistent_volume_reclaim_policy.as_str(),
            &SUPPORTED_RECLAIM_POLICIES,
        ));
    }

    // `nodeAffinity` (`validation.go:2053-2062`).
    let node_affinity_specified = if let Some(na) = spec.node_affinity.as_deref() {
        errs.append(validate_volume_node_affinity(
            na,
            opts,
            &path.child("nodeAffinity"),
        ));
        true
    } else {
        false
    };

    // Volume sources (`validation.go:2063-2246`).
    errs.append(validate_pv_sources(
        &spec.persistent_volume_source,
        node_affinity_specified,
        path,
    ));

    // Do not allow hostPath mounts of `/` to have a `Recycle` reclaim policy
    // (`validation.go:2248-2251`).
    if let Some(hp) = spec.persistent_volume_source.host_path.as_deref() {
        if clean_posix_path(&hp.path) == "/" && spec.persistent_volume_reclaim_policy == "Recycle" {
            errs.push(FieldError::forbidden(
                &path.child("persistentVolumeReclaimPolicy"),
                "may not be 'recycle' for a hostPath mount of '/'",
            ));
        }
    }

    // `storageClassName` (`validation.go:2253-2261`).
    if !spec.storage_class_name.is_empty() {
        let sc_path = path.child("storageClassName");
        errs.append(invalid_each(
            &sc_path,
            &spec.storage_class_name,
            name_is_dns_subdomain(&spec.storage_class_name, false),
        ));
    }

    // `volumeMode` (`validation.go:2262-2272`).
    if let Some(vm) = spec.volume_mode.as_deref() {
        if !SUPPORTED_VOLUME_MODES.contains(&vm) {
            errs.push(FieldError::not_supported(
                &path.child("volumeMode"),
                vm,
                &SUPPORTED_VOLUME_MODES,
            ));
        }
    }

    // `volumeAttributesClassName` (`validation.go:2273-2284`;
    // `VolumeAttributesClass` is GA and locked to true in v1.37.3).
    if let Some(vac) = spec.volume_attributes_class_name.as_deref() {
        let vac_path = path.child("volumeAttributesClassName");
        if vac.is_empty() {
            errs.push(FieldError::required(
                &vac_path,
                "an empty string is disallowed",
            ));
        } else {
            errs.append(invalid_each(
                &vac_path,
                vac,
                name_is_dns_subdomain(vac, false),
            ));
        }
        if spec.persistent_volume_source.csi.is_none() {
            errs.push(FieldError::required(
                &path.child("csi"),
                "has to be specified when using volumeAttributesClassName",
            ));
        }
    }

    errs
}

/// `accessModes` (`validation.go:2006-2024`).
fn validate_pv_access_modes(modes: &[String], am_path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if modes.is_empty() {
        errs.push(FieldError::required(am_path, ""));
    }
    let mut found_rwop = false;
    let mut found_other = false;
    for mode in modes {
        if !SUPPORTED_ACCESS_MODES.contains(&mode.as_str()) {
            errs.push(FieldError::not_supported(
                am_path,
                mode.as_str(),
                &SUPPORTED_ACCESS_MODES,
            ));
        } else if mode == "ReadWriteOncePod" {
            found_rwop = true;
        } else {
            found_other = true;
        }
    }
    if found_rwop && found_other {
        errs.push(FieldError::forbidden(
            am_path,
            "may not use ReadWriteOncePod with other access modes",
        ));
    }
    errs
}

/// `capacity` (`validation.go:2026-2039`).
fn validate_pv_capacity(
    capacity: Option<&BTreeMap<String, Quantity>>,
    cap_path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(cap) = capacity else {
        errs.push(FieldError::required(cap_path, ""));
        errs.push(FieldError::not_supported(
            cap_path,
            BadValue::Null,
            &["storage"],
        ));
        return errs;
    };
    if cap.is_empty() {
        errs.push(FieldError::required(cap_path, ""));
    }
    if !cap.contains_key("storage") || cap.len() > 1 {
        errs.push(FieldError::not_supported(
            cap_path,
            capacity_bad_value(cap),
            &["storage"],
        ));
    }
    let zero = Quantity::default();
    for (r, qty) in cap {
        let rp = cap_path.key(r);
        if qty < &zero {
            errs.push(FieldError::invalid(
                &rp,
                qty.as_str(),
                "must be a valid resource quantity",
            ));
        }
        if qty <= &zero {
            errs.push(FieldError::invalid(
                &rp,
                qty.as_str(),
                "must be greater than zero",
            ));
        }
    }
    errs
}

fn capacity_bad_value(cap: &BTreeMap<String, Quantity>) -> BadValue {
    let map: BTreeMap<String, String> = cap
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().to_owned()))
        .collect();
    BadValue::string_map(Some(&map))
}

/// Minimal `path.Clean` for checking whether a `hostPath` resolves to `/`.
fn clean_posix_path(raw: &str) -> String {
    if raw.is_empty() {
        return ".".to_owned();
    }
    let rooted = raw.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() && parts.last().copied() != Some("..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if rooted {
        format!("/{}", parts.join("/"))
    } else if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

fn check_single_volume(
    num_volumes: &mut usize,
    field_name: &str,
    path: &FieldPath,
    errs: &mut ErrorList,
) -> bool {
    if *num_volumes > 0 {
        errs.push(FieldError::forbidden(
            &path.child(field_name),
            "may not specify more than 1 volume type",
        ));
        false
    } else {
        *num_volumes += 1;
        true
    }
}

fn validate_pv_sources(
    src: &PersistentVolumeSource,
    node_affinity_specified: bool,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut num_volumes: usize = 0;

    validate_pv_sources_part1(src, path, &mut num_volumes, &mut errs);
    validate_pv_sources_part2(src, path, &mut num_volumes, &mut errs);
    validate_pv_sources_part3(
        src,
        node_affinity_specified,
        path,
        &mut num_volumes,
        &mut errs,
    );

    if num_volumes == 0 {
        errs.push(FieldError::required(path, "must specify a volume type"));
    }
    errs
}

fn validate_pv_sources_part1(
    src: &PersistentVolumeSource,
    path: &FieldPath,
    num_volumes: &mut usize,
    errs: &mut ErrorList,
) {
    if let Some(hp) = src.host_path.as_deref() {
        if check_single_volume(num_volumes, "hostPath", path, errs) {
            errs.append(validate_host_path_source(hp, &path.child("hostPath")));
        }
    }
    if let Some(gce) = src.gce_persistent_disk.as_deref() {
        if check_single_volume(num_volumes, "gcePersistentDisk", path, errs)
            && gce.pd_name.is_empty()
        {
            errs.push(FieldError::required(
                &path.child("persistentDisk").child("pdName"),
                "",
            ));
        }
    }
    if let Some(aws) = src.aws_elastic_block_store.as_deref() {
        if check_single_volume(num_volumes, "awsElasticBlockStore", path, errs)
            && aws.volume_id.is_empty()
        {
            errs.push(FieldError::required(
                &path.child("awsElasticBlockStore").child("volumeID"),
                "",
            ));
        }
    }
    if let Some(gl) = src.glusterfs.as_deref() {
        if check_single_volume(num_volumes, "glusterfs", path, errs) {
            let p = path.child("glusterfs");
            if gl.endpoints.is_empty() {
                errs.push(FieldError::required(&p.child("endpoints"), ""));
            }
            if gl.path.is_empty() {
                errs.push(FieldError::required(&p.child("path"), ""));
            }
        }
    }
    if let Some(fl) = src.flocker.as_deref() {
        if check_single_volume(num_volumes, "flocker", path, errs)
            && fl.dataset_name.is_empty()
            && fl.dataset_uuid.is_empty()
        {
            errs.push(FieldError::required(
                &path.child("flocker"),
                "must specify either datasetName or datasetUUID",
            ));
        }
    }
    if let Some(nfs) = src.nfs.as_deref() {
        if check_single_volume(num_volumes, "nfs", path, errs) {
            errs.append(validate_nfs_source(nfs, &path.child("nfs")));
        }
    }
    if let Some(rbd) = src.rbd.as_deref() {
        if check_single_volume(num_volumes, "rbd", path, errs) {
            let p = path.child("rbd");
            if rbd.monitors.as_deref().is_none_or(<[_]>::is_empty) {
                errs.push(FieldError::required(&p.child("monitors"), ""));
            }
            if rbd.image.is_empty() {
                errs.push(FieldError::required(&p.child("image"), ""));
            }
        }
    }
}

fn validate_pv_sources_part2(
    src: &PersistentVolumeSource,
    path: &FieldPath,
    num_volumes: &mut usize,
    errs: &mut ErrorList,
) {
    if let Some(q) = src.quobyte.as_deref() {
        if check_single_volume(num_volumes, "quobyte", path, errs) {
            let p = path.child("quobyte");
            if q.registry.is_empty() {
                errs.push(FieldError::required(
                    &p.child("registry"),
                    "must be a host:port pair or multiple pairs separated by commas",
                ));
            }
            if q.volume.is_empty() {
                errs.push(FieldError::required(&p.child("volume"), ""));
            }
        }
    }
    if let Some(c) = src.cephfs.as_deref() {
        if check_single_volume(num_volumes, "cephFS", path, errs)
            && c.monitors.as_deref().is_none_or(<[_]>::is_empty)
        {
            errs.push(FieldError::required(
                &path.child("cephfs").child("monitors"),
                "",
            ));
        }
    }
    if let Some(iscsi) = src.iscsi.as_deref() {
        if check_single_volume(num_volumes, "iscsi", path, errs) {
            let p = path.child("iscsi");
            if iscsi.target_portal.is_empty() {
                errs.push(FieldError::required(&p.child("targetPortal"), ""));
            }
            if iscsi.iqn.is_empty() {
                errs.push(FieldError::required(&p.child("iqn"), ""));
            }
            if !(0..=255).contains(&iscsi.lun) {
                errs.push(FieldError::invalid(
                    &p.child("lun"),
                    i64::from(iscsi.lun),
                    "must be between 0 and 255, inclusive",
                ));
            }
        }
    }
    if let Some(cinder) = src.cinder.as_deref() {
        if check_single_volume(num_volumes, "cinder", path, errs) && cinder.volume_id.is_empty() {
            errs.push(FieldError::required(
                &path.child("cinder").child("volumeID"),
                "",
            ));
        }
    }
    if let Some(fc) = src.fc.as_deref() {
        if check_single_volume(num_volumes, "fc", path, errs) {
            let p = path.child("fc");
            if fc.target_wwns.is_empty() && fc.wwids.is_empty() {
                errs.push(FieldError::required(
                    &p.child("targetWWNs"),
                    "must specify either targetWWNs or wwids",
                ));
            }
            if !fc.target_wwns.is_empty() && fc.lun.is_none() {
                errs.push(FieldError::required(&p.child("lun"), ""));
            }
        }
    }
    // `validation.go:2160-2163`: `FlexVolume` increments `numVolumes` directly.
    if let Some(flex) = src.flex_volume.as_deref() {
        *num_volumes += 1;
        if flex.driver.is_empty() {
            errs.push(FieldError::required(
                &path.child("flexVolume").child("driver"),
                "",
            ));
        }
    }
    if let Some(af) = src.azure_file.as_deref() {
        if check_single_volume(num_volumes, "azureFile", path, errs) {
            let p = path.child("azureFile");
            if af.secret_name.is_empty() {
                errs.push(FieldError::required(&p.child("secretName"), ""));
            }
            if af.share_name.is_empty() {
                errs.push(FieldError::required(&p.child("shareName"), ""));
            }
        }
    }
}

fn validate_pv_sources_part3(
    src: &PersistentVolumeSource,
    node_affinity_specified: bool,
    path: &FieldPath,
    num_volumes: &mut usize,
    errs: &mut ErrorList,
) {
    if let Some(vs) = src.vsphere_volume.as_deref() {
        if check_single_volume(num_volumes, "vsphereVolume", path, errs)
            && vs.volume_path.is_empty()
        {
            errs.push(FieldError::required(
                &path.child("vsphereVolume").child("volumePath"),
                "",
            ));
        }
    }
    if let Some(pd) = src.photon_persistent_disk.as_deref() {
        if check_single_volume(num_volumes, "photonPersistentDisk", path, errs)
            && pd.pd_id.is_empty()
        {
            errs.push(FieldError::required(
                &path.child("photonPersistentDisk").child("pdID"),
                "",
            ));
        }
    }
    if let Some(px) = src.portworx_volume.as_deref() {
        if check_single_volume(num_volumes, "portworxVolume", path, errs) && px.volume_id.is_empty()
        {
            errs.push(FieldError::required(
                &path.child("portworxVolume").child("volumeID"),
                "",
            ));
        }
    }
    if let Some(ad) = src.azure_disk.as_deref() {
        if check_single_volume(num_volumes, "azureDisk", path, errs) {
            let p = path.child("azureDisk");
            if ad.disk_name.is_empty() {
                errs.push(FieldError::required(&p.child("diskName"), ""));
            }
            if ad.disk_uri.is_empty() {
                errs.push(FieldError::required(&p.child("diskURI"), ""));
            }
        }
    }
    if let Some(sio) = src.scale_io.as_deref() {
        if check_single_volume(num_volumes, "scaleIO", path, errs) {
            let p = path.child("scaleIO");
            if sio.gateway.is_empty() {
                errs.push(FieldError::required(&p.child("gateway"), ""));
            }
            if sio.system.is_empty() {
                errs.push(FieldError::required(&p.child("system"), ""));
            }
            if sio.secret_ref.is_none() {
                errs.push(FieldError::required(&p.child("secretRef"), ""));
            }
        }
    }
    if let Some(local) = src.local.as_deref() {
        if check_single_volume(num_volumes, "local", path, errs) {
            errs.append(validate_local_source(local, &path.child("local")));
            if !node_affinity_specified {
                errs.push(FieldError::required(
                    &path.child("nodeAffinity"),
                    "Local volume requires node affinity",
                ));
            }
        }
    }
    if let Some(sos) = src.storageos.as_deref() {
        if check_single_volume(num_volumes, "storageos", path, errs) && sos.volume_name.is_empty() {
            errs.push(FieldError::required(
                &path.child("storageos").child("volumeName"),
                "",
            ));
        }
    }
    if let Some(csi) = src.csi.as_deref() {
        if check_single_volume(num_volumes, "csi", path, errs) {
            errs.append(validate_csi_pv_source(csi, &path.child("csi")));
        }
    }
}

fn validate_path_no_backsteps(target: &str, path: &FieldPath) -> ErrorList {
    if target.split('/').any(|seg| seg == "..") {
        FieldError::invalid(path, target, "must not contain '..'").into()
    } else {
        ErrorList::new()
    }
}

fn validate_host_path_source(hp: &HostPathVolumeSource, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if hp.path.is_empty() {
        errs.push(FieldError::required(&path.child("path"), ""));
        return errs;
    }
    errs.append(validate_path_no_backsteps(&hp.path, &path.child("path")));
    if let Some(ty) = hp.type_.as_deref() {
        if !SUPPORTED_HOST_PATH_TYPES.contains(&ty) {
            errs.push(FieldError::not_supported(
                &path.child("type"),
                ty,
                &SUPPORTED_HOST_PATH_TYPES,
            ));
        }
    }
    errs
}

fn validate_nfs_source(nfs: &NFSVolumeSource, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if nfs.server.is_empty() {
        errs.push(FieldError::required(&path.child("server"), ""));
    }
    if nfs.path.is_empty() {
        errs.push(FieldError::required(&path.child("path"), ""));
    }
    if !nfs.path.starts_with('/') {
        errs.push(FieldError::invalid(
            &path.child("path"),
            &nfs.path,
            "must be an absolute path",
        ));
    }
    errs
}

fn validate_local_source(local: &LocalVolumeSource, path: &FieldPath) -> ErrorList {
    if local.path.is_empty() {
        return FieldError::required(&path.child("path"), "").into();
    }
    validate_path_no_backsteps(&local.path, &path.child("path"))
}

fn validate_pv_secret_ref(sr: &SecretReference, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if sr.name.is_empty() {
        errs.push(FieldError::required(&path.child("name"), ""));
    } else {
        errs.append(invalid_each(
            &path.child("name"),
            &sr.name,
            name_is_dns_subdomain(&sr.name, false),
        ));
    }
    if sr.namespace.is_empty() {
        errs.push(FieldError::required(&path.child("namespace"), ""));
    } else {
        errs.append(invalid_each(
            &path.child("namespace"),
            &sr.namespace,
            is_dns1123_label(&sr.namespace),
        ));
    }
    errs
}

fn validate_csi_pv_source(csi: &CSIPersistentVolumeSource, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let driver_path = path.child("driver");
    if csi.driver.is_empty() {
        errs.push(FieldError::required(&driver_path, ""));
    } else {
        if csi.driver.len() > 63 {
            errs.push(FieldError::too_long(&driver_path, 63));
        }
        let lower = csi.driver.to_ascii_lowercase();
        errs.append(invalid_each(
            &driver_path,
            &csi.driver,
            name_is_dns_subdomain(&lower, false),
        ));
    }
    if csi.volume_handle.is_empty() {
        errs.push(FieldError::required(&path.child("volumeHandle"), ""));
    }
    if let Some(sr) = csi.controller_publish_secret_ref.as_deref() {
        errs.append(validate_pv_secret_ref(
            sr,
            &path.child("controllerPublishSecretRef"),
        ));
    }
    if let Some(sr) = csi.controller_expand_secret_ref.as_deref() {
        errs.append(validate_pv_secret_ref(
            sr,
            &path.child("controllerExpandSecretRef"),
        ));
    }
    if let Some(sr) = csi.node_publish_secret_ref.as_deref() {
        errs.append(validate_pv_secret_ref(
            sr,
            &path.child("nodePublishSecretRef"),
        ));
    }
    if let Some(sr) = csi.node_expand_secret_ref.as_deref() {
        errs.append(validate_pv_secret_ref(
            sr,
            &path.child("nodeExpandSecretRef"),
        ));
    }
    errs
}

fn validate_volume_node_affinity(
    na: &VolumeNodeAffinity,
    opts: PvSpecOptions,
    path: &FieldPath,
) -> ErrorList {
    if let Some(req) = na.required.as_deref() {
        validate_pv_node_selector(
            req,
            !opts.allow_invalid_label_value_in_required_node_affinity,
            &path.child("required"),
        )
    } else {
        FieldError::required(
            &path.child("required"),
            "must specify required node constraints",
        )
        .into()
    }
}

fn validate_pv_node_selector(ns: &NodeSelector, check_values: bool, path: &FieldPath) -> ErrorList {
    let tp = path.child("nodeSelectorTerms");
    let terms = ns.node_selector_terms.as_deref().unwrap_or_default();
    if terms.is_empty() {
        return FieldError::required(&tp, "must have at least one node selector term").into();
    }
    let mut errs = ErrorList::new();
    for (i, t) in terms.iter().enumerate() {
        let ep = tp.index(i).child("matchExpressions");
        for (j, rq) in t.match_expressions.iter().enumerate() {
            errs.append(validate_pv_node_req(rq, check_values, &ep.index(j)));
        }
        let fp = tp.index(i).child("matchFields");
        for (j, rq) in t.match_fields.iter().enumerate() {
            errs.append(validate_pv_node_field_req(rq, &fp.index(j)));
        }
    }
    errs
}

fn validate_pv_node_req(
    rq: &NodeSelectorRequirement,
    check_values: bool,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let vp = path.child("values");
    match rq.operator.as_str() {
        "In" | "NotIn" => {
            if rq.values.is_empty() {
                errs.push(FieldError::required(
                    &vp,
                    "must be specified when `operator` is 'In' or 'NotIn'",
                ));
            }
        }
        "Exists" | "DoesNotExist" => {
            if !rq.values.is_empty() {
                errs.push(FieldError::forbidden(
                    &vp,
                    "may not be specified when `operator` is 'Exists' or 'DoesNotExist'",
                ));
            }
        }
        "Gt" | "Lt" => {
            if rq.values.len() != 1 {
                errs.push(FieldError::required(
                    &vp,
                    "must be specified single value when `operator` is 'Lt' or 'Gt'",
                ));
            }
        }
        other => errs.push(FieldError::invalid(
            &path.child("operator"),
            other,
            "not a valid selector operator",
        )),
    }
    errs.append(validate_label_name(&rq.key, &path.child("key")));
    if rq.operator == "Gt" || rq.operator == "Lt" {
        for (i, v) in rq.values.iter().enumerate() {
            if v.parse::<i64>().is_err() {
                errs.push(FieldError::invalid(
                    &vp.index(i),
                    v,
                    "must be a valid integer value when `operator` is 'Lt' or 'Gt'",
                ));
            }
        }
    } else if check_values {
        for (i, v) in rq.values.iter().enumerate() {
            errs.append(invalid_each(&vp.index(i), v, is_valid_label_value(v)));
        }
    }
    errs
}

fn validate_pv_node_field_req(rq: &NodeSelectorRequirement, path: &FieldPath) -> ErrorList {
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

/// `volumevalidation.checkMountOption` (`pkg/volume/validation/pv_validation.go:35-60`).
fn check_mount_option(pv: &PersistentVolume) -> ErrorList {
    let s = &pv.spec.persistent_volume_source;
    if s.gce_persistent_disk.is_some()
        || s.aws_elastic_block_store.is_some()
        || s.glusterfs.is_some()
        || s.nfs.is_some()
        || s.rbd.is_some()
        || s.quobyte.is_some()
        || s.iscsi.is_some()
        || s.cinder.is_some()
        || s.cephfs.is_some()
        || s.azure_file.is_some()
        || s.vsphere_volume.is_some()
        || s.azure_disk.is_some()
        || s.photon_persistent_disk.is_some()
    {
        return ErrorList::new();
    }
    if pv
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(MOUNT_OPTION_ANNOTATION))
    {
        return FieldError::forbidden(
            &FieldPath::new("metadata")
                .child("annotations")
                .child(MOUNT_OPTION_ANNOTATION),
            "may not specify mount options for this volume type",
        )
        .into();
    }
    ErrorList::new()
}

/// Semantic equality for `PersistentVolumeSource`: normalises empty optional
/// maps/slices (`csi.volumeAttributes`, `flexVolume.options`, `rbd.monitors`,
/// `cephfs.monitors`) so `None` equals `Some(empty)`.
fn pv_source_semantic_eq(a: &PersistentVolumeSource, b: &PersistentVolumeSource) -> bool {
    if a == b {
        return true;
    }
    let norm = |s: &PersistentVolumeSource| {
        let mut s = s.clone();
        if let Some(c) = s.csi.as_deref_mut() {
            if c.volume_attributes.as_ref().is_some_and(BTreeMap::is_empty) {
                c.volume_attributes = None;
            }
        }
        if let Some(f) = s.flex_volume.as_deref_mut() {
            if f.options.as_ref().is_some_and(BTreeMap::is_empty) {
                f.options = None;
            }
        }
        if let Some(r) = s.rbd.as_deref_mut() {
            if r.monitors.as_ref().is_some_and(Vec::is_empty) {
                r.monitors = None;
            }
        }
        if let Some(c) = s.cephfs.as_deref_mut() {
            if c.monitors.as_ref().is_some_and(Vec::is_empty) {
                c.monitors = None;
            }
        }
        s
    };
    norm(a) == norm(b)
}

/// `betaToGALabel` (`validation.go:9701-9707`).
fn beta_to_ga_label(key: &str) -> Option<&'static str> {
    match key {
        "failure-domain.beta.kubernetes.io/zone" => Some("topology.kubernetes.io/zone"),
        "failure-domain.beta.kubernetes.io/region" => Some("topology.kubernetes.io/region"),
        "beta.kubernetes.io/os" => Some("kubernetes.io/os"),
        "beta.kubernetes.io/arch" => Some("kubernetes.io/arch"),
        "beta.kubernetes.io/instance-type" => Some("node.kubernetes.io/instance-type"),
        _ => None,
    }
}

/// `validatePvNodeAffinity` (`validation.go:9714-9740`): immutable except
/// upgrading known beta label keys to their GA equivalents.
fn pv_node_affinity_eq(new: Option<&VolumeNodeAffinity>, old: &VolumeNodeAffinity) -> bool {
    let Some(new) = new else {
        return false;
    };
    match (new.required.as_deref(), old.required.as_deref()) {
        (None, None) => true,
        (Some(nr), Some(or)) => {
            let nt = nr.node_selector_terms.as_deref().unwrap_or_default();
            let ot = or.node_selector_terms.as_deref().unwrap_or_default();
            nt.len() == ot.len()
                && nt.iter().zip(ot).all(|(a, b)| {
                    req_slice_eq(&a.match_expressions, &b.match_expressions)
                        && req_slice_eq(&a.match_fields, &b.match_fields)
                })
        }
        _ => false,
    }
}

fn req_slice_eq(new: &[NodeSelectorRequirement], old: &[NodeSelectorRequirement]) -> bool {
    new.len() == old.len()
        && new.iter().zip(old).all(|(n, o)| {
            let key_ok = n.key == o.key || beta_to_ga_label(&o.key) == Some(n.key.as_str());
            key_ok && n.operator == o.operator && n.values == o.values
        })
}
