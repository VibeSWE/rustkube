//! `PersistentVolumeClaim` validation and data-source preparation: ports of
//! `k8s.io/kubernetes/pkg/apis/core/validation/validation.go:2343-2672` and
//! `k8s.io/kubernetes/pkg/api/persistentvolumeclaim/util.go:37-182`
//! (Kubernetes v1.37.3).

use rk_api_meta::Quantity;
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, LabelSelectorValidationOptions, invalid_each,
    is_dns1123_subdomain, name_is_dns_label, name_is_dns_subdomain,
    validate_label_selector_with_options, validate_object_meta, validate_object_meta_update,
};

use crate::core_v1::{
    PersistentVolumeClaim, PersistentVolumeClaimSpec, TypedLocalObjectReference,
    TypedObjectReference,
};

/// `sets.List(supportedAccessModes)` (alphabetical, as upstream formats it).
const SUPPORTED_ACCESS_MODES: [&str; 4] = [
    "ReadOnlyMany",
    "ReadWriteMany",
    "ReadWriteOnce",
    "ReadWriteOncePod",
];

/// `sets.List(supportedVolumeModes)`.
const SUPPORTED_VOLUME_MODES: [&str; 2] = ["Block", "Filesystem"];

/// `core.BetaStorageClassAnnotation`.
const BETA_STORAGE_CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";

/// `isNotPositiveErrorMsg` (`validation.go:78`).
const IS_NOT_POSITIVE_ERROR_MSG: &str = "must be greater than zero";

/// `PersistentVolumeClaimSpecValidationOptions` (`validation.go:2343-2352`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersistentVolumeClaimSpecValidationOptions {
    /// `RecoverVolumeExpansionFailure` (GA and locked true in v1.37.3).
    pub enable_recover_from_expansion_failure: bool,
    /// `AllowInvalidLabelValueInSelector`: tolerate pre-existing invalid label
    /// values in `spec.selector.matchExpressions` on update.
    pub allow_invalid_label_value_in_selector: bool,
    /// `AllowInvalidAPIGroupInDataSourceOrRef`: tolerate pre-existing invalid
    /// `apiGroup` on `spec.dataSource` / `spec.dataSourceRef` on update.
    pub allow_invalid_api_group_in_data_source_or_ref: bool,
    /// `VolumeAttributesClass` (GA and locked true in v1.37.3).
    pub enable_volume_attributes_class: bool,
}

impl Default for PersistentVolumeClaimSpecValidationOptions {
    fn default() -> Self {
        Self::for_create()
    }
}

impl PersistentVolumeClaimSpecValidationOptions {
    /// `ValidationOptionsForPersistentVolumeClaimCreate` (`validation.go:2354-2360`)
    /// with the v1.37.3 default feature gate set.
    #[must_use]
    pub const fn for_create() -> Self {
        Self {
            enable_recover_from_expansion_failure: true,
            allow_invalid_label_value_in_selector: false,
            allow_invalid_api_group_in_data_source_or_ref: false,
            enable_volume_attributes_class: true,
        }
    }

    /// `ValidationOptionsForPersistentVolumeClaim(pvc, oldPvc)`
    /// (`validation.go:2362-2390`).
    #[must_use]
    pub fn for_update(old: &PersistentVolumeClaim) -> Self {
        let mut opts = Self::for_create();
        opts.allow_invalid_api_group_in_data_source_or_ref =
            allow_invalid_api_group_in_data_source_or_ref(&old.spec);
        if old.spec.volume_attributes_class_name.is_some() {
            opts.enable_volume_attributes_class = true;
        }
        let strict = LabelSelectorValidationOptions {
            allow_invalid_label_value_in_selector: false,
        };
        if !validate_label_selector_with_options(
            old.spec.selector.as_deref(),
            strict,
            &FieldPath::new(""),
        )
        .is_empty()
        {
            opts.allow_invalid_label_value_in_selector = true;
        }
        opts
    }
}

/// `allowInvalidAPIGroupInDataSourceOrRef` (`validation.go:2412-2420`).
fn allow_invalid_api_group_in_data_source_or_ref(spec: &PersistentVolumeClaimSpec) -> bool {
    spec.data_source
        .as_deref()
        .is_some_and(|ds| ds.api_group.is_some())
        || spec
            .data_source_ref
            .as_deref()
            .is_some_and(|r| r.api_group.is_some())
}

/// `pvcutil.DropDisabledFields` (`pkg/api/persistentvolumeclaim/util.go:37-54`):
/// with v1.37.3 default gates, `VolumeAttributesClass` is GA (true) while
/// `CrossNamespaceVolumeDataSource` is Alpha (false), so a cross-namespace
/// `dataSourceRef` is dropped unless `old_spec` already used `dataSourceRef`.
pub fn drop_disabled_pvc_fields(
    spec: &mut PersistentVolumeClaimSpec,
    old_spec: Option<&PersistentVolumeClaimSpec>,
) {
    let cross_ns = spec
        .data_source_ref
        .as_deref()
        .and_then(|r| r.namespace.as_deref())
        .is_some_and(|ns| !ns.is_empty());
    let old_has_ref = old_spec.is_some_and(|o| o.data_source_ref.is_some());
    if cross_ns && !old_has_ref {
        spec.data_source_ref = None;
    }
}

fn data_source_is_pvc_or_snapshot(ds: Option<&TypedLocalObjectReference>) -> bool {
    let Some(ds) = ds else {
        return false;
    };
    let group = ds.api_group.as_deref().unwrap_or_default();
    (ds.kind == "PersistentVolumeClaim" && group.is_empty())
        || (ds.kind == "VolumeSnapshot" && group == "snapshot.storage.k8s.io")
}

/// `pvcutil.EnforceDataSourceBackwardsCompatibility`
/// (`pkg/api/persistentvolumeclaim/util.go:66-89`): drops non-(PVC|VolumeSnapshot)
/// `dataSource` values when neither `old_spec` nor `spec.dataSourceRef` uses
/// data sources.
pub fn enforce_data_source_backwards_compatibility(
    spec: &mut PersistentVolumeClaimSpec,
    old_spec: Option<&PersistentVolumeClaimSpec>,
) {
    if old_spec.is_some_and(|o| o.data_source.is_some() || o.data_source_ref.is_some()) {
        return;
    }
    if spec.data_source_ref.is_some() {
        return;
    }
    if !data_source_is_pvc_or_snapshot(spec.data_source.as_deref()) {
        spec.data_source = None;
    }
}

/// `pvcutil.NormalizeDataSources` (`pkg/api/persistentvolumeclaim/util.go:158-182`):
/// mirrors `dataSource` <-> `dataSourceRef` when only one is set (and
/// `dataSourceRef.namespace` is unset or empty).
pub fn normalize_data_sources(spec: &mut PersistentVolumeClaimSpec) {
    if let (Some(ds), None) = (spec.data_source.as_deref(), spec.data_source_ref.as_deref()) {
        spec.data_source_ref = Some(Box::new(TypedObjectReference {
            api_group: ds.api_group.clone(),
            kind: ds.kind.clone(),
            name: ds.name.clone(),
            namespace: None,
        }));
    } else if let (None, Some(r)) = (spec.data_source.as_deref(), spec.data_source_ref.as_deref()) {
        if r.namespace.as_deref().is_none_or(str::is_empty) {
            spec.data_source = Some(Box::new(TypedLocalObjectReference {
                api_group: r.api_group.clone(),
                kind: r.kind.clone(),
                name: r.name.clone(),
            }));
        }
    }
}

/// `persistentvolumeclaimStrategy.PrepareForCreate` spec steps: drop disabled
/// fields, enforce legacy `dataSource` backwards compatibility, and normalize
/// `dataSource` / `dataSourceRef`.
pub fn prepare_pvc_spec_for_create(spec: &mut PersistentVolumeClaimSpec) {
    drop_disabled_pvc_fields(spec, None);
    enforce_data_source_backwards_compatibility(spec, None);
    normalize_data_sources(spec);
}

/// `persistentvolumeclaimStrategy.PrepareForUpdate` spec steps on `new_spec`.
pub fn prepare_pvc_spec_for_update(
    spec: &mut PersistentVolumeClaimSpec,
    old_spec: &PersistentVolumeClaimSpec,
) {
    drop_disabled_pvc_fields(spec, Some(old_spec));
    enforce_data_source_backwards_compatibility(spec, Some(old_spec));
    normalize_data_sources(spec);
}

/// Shared check for `validateDataSource` (`validation.go:2430-2453`) and
/// `validateDataSourceRef` (`validation.go:2456-2485`).
fn validate_typed_ref(
    name: &str,
    kind: &str,
    api_group: Option<&str>,
    path: &FieldPath,
    allow_invalid_api_group: bool,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if name.is_empty() {
        errs.push(FieldError::required(&path.child("name"), ""));
    }
    if kind.is_empty() {
        errs.push(FieldError::required(&path.child("kind"), ""));
    }
    let group = api_group.unwrap_or_default();
    if group.is_empty() && kind != "PersistentVolumeClaim" {
        errs.push(FieldError::invalid(
            path,
            kind,
            "must be 'PersistentVolumeClaim' when referencing the default apiGroup",
        ));
    }
    if !group.is_empty() && !allow_invalid_api_group {
        errs.append(invalid_each(
            &path.child("apiGroup"),
            group,
            is_dns1123_subdomain(group),
        ));
    }
    errs
}

/// `validateDataSource` (`validation.go:2430-2453`).
fn validate_data_source(
    ds: &TypedLocalObjectReference,
    path: &FieldPath,
    allow_invalid_api_group: bool,
) -> ErrorList {
    validate_typed_ref(
        &ds.name,
        &ds.kind,
        ds.api_group.as_deref(),
        path,
        allow_invalid_api_group,
    )
}

/// `validateDataSourceRef` (`validation.go:2456-2485`).
fn validate_data_source_ref(
    r: &TypedObjectReference,
    path: &FieldPath,
    allow_invalid_api_group: bool,
) -> ErrorList {
    let mut errs = validate_typed_ref(
        &r.name,
        &r.kind,
        r.api_group.as_deref(),
        path,
        allow_invalid_api_group,
    );
    if let Some(ns) = r.namespace.as_deref().filter(|n| !n.is_empty()) {
        errs.append(invalid_each(
            &path.child("namespace"),
            ns,
            name_is_dns_label(ns, false),
        ));
    }
    errs
}

fn storage_qty(map: Option<&std::collections::BTreeMap<String, Quantity>>) -> Quantity {
    map.and_then(|r| r.get("storage"))
        .cloned()
        .unwrap_or_default()
}

/// `isDataSourceEqualDataSourceRef` (`validation.go:2560-2562`).
fn is_data_source_equal_data_source_ref(
    ds: &TypedLocalObjectReference,
    r: &TypedObjectReference,
) -> bool {
    ds.api_group == r.api_group && ds.kind == r.kind && ds.name == r.name
}

/// `ValidatePersistentVolumeClaim` (`validation.go:2423-2427`) with default
/// create options.
#[must_use]
pub fn validate_persistent_volume_claim(pvc: &PersistentVolumeClaim) -> ErrorList {
    validate_persistent_volume_claim_with_options(
        pvc,
        PersistentVolumeClaimSpecValidationOptions::for_create(),
    )
}

/// `ValidatePersistentVolumeClaim(pvc, opts)` (`validation.go:2423-2427`).
#[must_use]
pub fn validate_persistent_volume_claim_with_options(
    pvc: &PersistentVolumeClaim,
    opts: PersistentVolumeClaimSpecValidationOptions,
) -> ErrorList {
    let mut errs = validate_object_meta(
        &pvc.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_persistent_volume_claim_spec_with_options(
        &pvc.spec,
        &FieldPath::new("spec"),
        opts,
    ));
    errs
}

/// `ValidatePersistentVolumeClaimSpec` (`validation.go:2488-2558`) with
/// default create options.
#[must_use]
pub fn validate_persistent_volume_claim_spec(
    spec: &PersistentVolumeClaimSpec,
    path: &FieldPath,
) -> ErrorList {
    validate_persistent_volume_claim_spec_with_options(
        spec,
        path,
        PersistentVolumeClaimSpecValidationOptions::for_create(),
    )
}

/// `ValidatePersistentVolumeClaimSpec(spec, fldPath, opts)`
/// (`validation.go:2488-2558`).
#[must_use]
pub fn validate_persistent_volume_claim_spec_with_options(
    spec: &PersistentVolumeClaimSpec,
    path: &FieldPath,
    opts: PersistentVolumeClaimSpecValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let modes_path = path.child("accessModes");
    if spec.access_modes.is_empty() {
        errs.push(FieldError::required(
            &modes_path,
            "at least 1 access mode is required",
        ));
    }
    if spec.selector.is_some() {
        let sel_opts = LabelSelectorValidationOptions {
            allow_invalid_label_value_in_selector: opts.allow_invalid_label_value_in_selector,
        };
        errs.append(validate_label_selector_with_options(
            spec.selector.as_deref(),
            sel_opts,
            &path.child("selector"),
        ));
    }

    let (mut found_rwop, mut found_non_rwop) = (false, false);
    for mode in &spec.access_modes {
        let supported = SUPPORTED_ACCESS_MODES.contains(&mode.as_str());
        if !supported {
            errs.push(FieldError::not_supported(
                &modes_path,
                mode.as_str(),
                &SUPPORTED_ACCESS_MODES,
            ));
        }
        if mode == "ReadWriteOncePod" {
            found_rwop = true;
        } else if supported {
            found_non_rwop = true;
        }
    }
    if found_rwop && found_non_rwop {
        errs.push(FieldError::forbidden(
            &modes_path,
            "may not use ReadWriteOncePod with other access modes",
        ));
    }

    // Upstream's path: `fldPath.Child("resources").Key("storage")` -> `spec.resources[storage]`.
    let storage_path = path.child("resources").key("storage");
    match spec
        .resources
        .requests
        .as_ref()
        .and_then(|r| r.get("storage"))
    {
        None => errs.push(FieldError::required(&storage_path, "")),
        Some(q) if *q <= Quantity::default() => {
            errs.push(FieldError::invalid(
                &storage_path,
                q.as_str(),
                IS_NOT_POSITIVE_ERROR_MSG,
            ));
        }
        Some(_) => {}
    }

    if let Some(sc) = spec.storage_class_name.as_deref().filter(|s| !s.is_empty()) {
        errs.append(invalid_each(
            &path.child("storageClassName"),
            sc,
            name_is_dns_subdomain(sc, false),
        ));
    }
    if let Some(vm) = spec.volume_mode.as_deref() {
        if !SUPPORTED_VOLUME_MODES.contains(&vm) {
            errs.push(FieldError::not_supported(
                &path.child("volumeMode"),
                vm,
                &SUPPORTED_VOLUME_MODES,
            ));
        }
    }

    errs.append(validate_pvc_data_sources(
        spec,
        path,
        opts.allow_invalid_api_group_in_data_source_or_ref,
    ));

    if opts.enable_volume_attributes_class {
        if let Some(vac) = spec
            .volume_attributes_class_name
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            errs.append(invalid_each(
                &path.child("volumeAttributesClassName"),
                vac,
                name_is_dns_subdomain(vac, false),
            ));
        }
    }

    errs
}

/// Validates `spec.dataSource`, `spec.dataSourceRef`, and their cross-field
/// invariants (`validation.go:2534-2550`).
fn validate_pvc_data_sources(
    spec: &PersistentVolumeClaimSpec,
    path: &FieldPath,
    allow_invalid_api_group: bool,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let ds = spec.data_source.as_deref();
    let dsr = spec.data_source_ref.as_deref();
    if let Some(ds) = ds {
        errs.append(validate_data_source(
            ds,
            &path.child("dataSource"),
            allow_invalid_api_group,
        ));
    }
    if let Some(r) = dsr {
        errs.append(validate_data_source_ref(
            r,
            &path.child("dataSourceRef"),
            allow_invalid_api_group,
        ));
    }
    // Upstream passes `*field.Path` as BadValue, which Go `ErrorBody`
    // marshals via `json.Marshal` to `{}`.
    if dsr
        .and_then(|r| r.namespace.as_deref())
        .is_some_and(|n| !n.is_empty())
    {
        if ds.is_some() {
            errs.push(FieldError::invalid(
                path,
                BadValue::GoSyntax("{}".to_owned()),
                "may not be specified when dataSourceRef.namespace is specified",
            ));
        }
    } else if let (Some(ds), Some(r)) = (ds, dsr) {
        if !is_data_source_equal_data_source_ref(ds, r) {
            errs.push(FieldError::invalid(
                path,
                BadValue::GoSyntax("{}".to_owned()),
                "must match dataSourceRef",
            ));
        }
    }
    errs
}

/// `validateStorageClassUpgradeFromAnnotation` (`validation.go:2653-2660`).
fn validate_storage_class_upgrade_from_annotation(
    old_ann: Option<&String>,
    new_ann: Option<&String>,
    old_sc: Option<&String>,
    new_sc: Option<&String>,
) -> bool {
    let Some(old_sc_ann) = old_ann else {
        return false;
    };
    old_sc.is_none()
        && new_sc == Some(old_sc_ann)
        && (new_ann.is_none() || new_ann == Some(old_sc_ann))
}

/// `validateStorageClassUpgradeFromNil` (`validation.go:2667-2672`).
fn validate_storage_class_upgrade_from_nil(
    old_ann: Option<&String>,
    old_sc: Option<&String>,
    new_sc: Option<&String>,
) -> bool {
    new_sc.is_some() && old_sc.is_none() && old_ann.is_none_or(|ann| new_sc == Some(ann))
}

/// `ValidatePersistentVolumeClaimUpdate` (`validation.go:2565-2644`), deriving
/// options from `old` via [`PersistentVolumeClaimSpecValidationOptions::for_update`].
#[must_use]
pub fn validate_persistent_volume_claim_update(
    new: &PersistentVolumeClaim,
    old: &PersistentVolumeClaim,
) -> ErrorList {
    let opts = PersistentVolumeClaimSpecValidationOptions::for_update(old);
    validate_persistent_volume_claim_update_with_options(new, old, opts)
}

/// `ValidatePersistentVolumeClaimUpdate(newPvc, oldPvc, opts)`
/// (`validation.go:2565-2644`).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn validate_persistent_volume_claim_update_with_options(
    new: &PersistentVolumeClaim,
    old: &PersistentVolumeClaim,
    opts: PersistentVolumeClaimSpecValidationOptions,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_persistent_volume_claim_with_options(new, opts));

    let mut new_spec = new.spec.clone();
    let mut old_spec = old.spec.clone();
    // Mirror `PrepareForUpdate` normalizing legacy stored `old.Spec` so older
    // PVCs with only `dataSource` or only `dataSourceRef` stay updatable.
    normalize_data_sources(&mut old_spec);

    // `volumeName` may be bound once when previously empty.
    if old.spec.volume_name.is_empty() {
        old_spec.volume_name.clone_from(&new_spec.volume_name);
    }

    let old_ann = old
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(BETA_STORAGE_CLASS_ANNOTATION));
    let new_ann = new
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(BETA_STORAGE_CLASS_ANNOTATION));

    if validate_storage_class_upgrade_from_annotation(
        old_ann,
        new_ann,
        old.spec.storage_class_name.as_ref(),
        new.spec.storage_class_name.as_ref(),
    ) {
        new_spec.storage_class_name = None;
    } else {
        let old_val = old_ann.map_or("", String::as_str);
        let new_val = new_ann.map_or("", String::as_str);
        if old_val != new_val {
            errs.push(FieldError::immutable(
                &FieldPath::new("metadata")
                    .child("annotations")
                    .child(BETA_STORAGE_CLASS_ANNOTATION),
                new_val,
            ));
        }
        if validate_storage_class_upgrade_from_nil(
            old_ann,
            old.spec.storage_class_name.as_ref(),
            new.spec.storage_class_name.as_ref(),
        ) {
            new_spec
                .storage_class_name
                .clone_from(&old_spec.storage_class_name);
        }
    }

    if new.status.phase == "Bound" {
        if let Some(reqs) = new_spec.resources.requests.as_mut() {
            reqs.insert(
                "storage".to_owned(),
                storage_qty(old.spec.resources.requests.as_ref()),
            );
        }
        new_spec
            .volume_attributes_class_name
            .clone_from(&old_spec.volume_attributes_class_name);
    }

    if !rk_api_meta::semantic_eq(&new_spec, &old_spec) {
        errs.push(FieldError::forbidden(
            &FieldPath::new("spec"),
            "spec is immutable after creation except resources.requests and volumeAttributesClassName for bound claims",
        ));
    }

    let old_size = storage_qty(old.spec.resources.requests.as_ref());
    let new_size = storage_qty(new.spec.resources.requests.as_ref());
    let status_size = storage_qty(old.status.capacity.as_ref());

    if new_size.cmp(&old_size).is_lt() {
        let storage_req_path = FieldPath::new("spec")
            .child("resources")
            .child("requests")
            .child("storage");
        if !opts.enable_recover_from_expansion_failure {
            errs.push(FieldError::forbidden(
                &storage_req_path,
                "field can not be less than previous value",
            ));
        } else if new_size.cmp(&status_size).is_le() {
            errs.push(FieldError::forbidden(
                &storage_req_path,
                "field can not be less than status.capacity",
            ));
        }
    }

    // Upstream uses `field.NewPath("volumeMode")` (not `spec.volumeMode`).
    if new.spec.volume_mode != old.spec.volume_mode {
        errs.push(FieldError::immutable(
            &FieldPath::new("volumeMode"),
            BadValue::opt_str(new.spec.volume_mode.as_deref()),
        ));
    }

    if old.spec.volume_attributes_class_name != new.spec.volume_attributes_class_name
        && opts.enable_volume_attributes_class
        && old.status.current_volume_attributes_class_name.is_some()
    {
        let vac_path = FieldPath::new("spec").child("volumeAttributesClassName");
        match new.spec.volume_attributes_class_name.as_deref() {
            None => errs.push(FieldError::forbidden(
                &vac_path,
                "update to nil is forbidden when status.currentVolumeAttributesClassName is not nil",
            )),
            Some("") => errs.push(FieldError::forbidden(
                &vac_path,
                "update to empty string is forbidden when status.currentVolumeAttributesClassName is not nil",
            )),
            Some(_) => {}
        }
    }

    errs
}
