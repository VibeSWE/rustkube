//! `storage.k8s.io/v1` validation: ports of
//! `k8s.io/kubernetes/pkg/apis/storage/validation` (Kubernetes v1.38.0) for
//! StorageClass, CSIDriver, CSINode, CSIStorageCapacity, VolumeAttachment and
//! VolumeAttributesClass.
//!
//! Every function expects a **defaulted** object and returns upstream-exact
//! paths, types and messages. Feature gates are fixed at their v1.37
//! defaults (`SELinuxMountReadWriteOncePod`, `MutableCSINodeAllocatableCount`
//! and `CSIServiceAccountTokenSecrets` GA, `VolumeLimitScaling` beta-on,
//! `CSIVolumeHealth` alpha-off).
//!
//! `spec.source.inlineVolumeSpec` of a VolumeAttachment runs through
//! `ValidatePersistentVolumeSpec` in inline mode
//! ([`rk_api_core::validation::validate_inline_persistent_volume_spec`]).

use std::collections::{BTreeMap, BTreeSet};

use rk_api_core::core_v1::TopologySelectorTerm;
use rk_api_meta::generated::meta_v1::LabelSelector;
use rk_api_meta::semantic::semantic_eq;
use rk_api_meta::{ObjectMeta, Quantity};

use crate::storage_v1::{
    CSIDriver, CSIDriverSpec, CSINode, CSINodeDriver, CSIStorageCapacity, StorageClass,
    StorageHealth, StorageHealthCondition, TokenRequest, VolumeAttachment, VolumeAttachmentSource,
    VolumeAttachmentStatus, VolumeAttributesClass, VolumeError,
};

pub use rk_api_meta::validation::*;

const MAX_PROVISIONER_PARAMETER_SIZE: usize = 256 * (1 << 10);
const MAX_PROVISIONER_PARAMETER_LEN: usize = 512;
const MAX_ATTACHED_VOLUME_METADATA_SIZE: usize = 256 * (1 << 10);
const MAX_VOLUME_ERROR_MESSAGE_SIZE: usize = 1024;
const CSI_NODE_ID_MAX_LENGTH: usize = 256;
const MAX_STORAGE_HEALTH_CONDITIONS: usize = 16;
const CSI_DRIVER_NAME_MAX_LENGTH: usize = 63;
const MAX_TOPOLOGY_VALIDATION_ERRORS: usize = 256;

fn metadata_path() -> FieldPath {
    FieldPath::new("metadata")
}

/// `rest.BeforeUpdate` -> `validateCommonFields` for a cluster-scoped kind
/// named by a DNS subdomain: `ValidateObjectMeta` then
/// `ValidateObjectMetaUpdate` (immutable `uid` / `name` /
/// `creationTimestamp`, no new finalizers while deleting), which upstream
/// runs **before** the strategy's `ValidateUpdate`.
fn validate_common_update_fields(new: &ObjectMeta, old: &ObjectMeta) -> ErrorList {
    let mut errs = validate_object_meta(new, false, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_object_meta_update(new, old, &metadata_path()));
    errs
}

fn len_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn map_size(m: Option<&BTreeMap<String, String>>) -> usize {
    m.into_iter()
        .flatten()
        .map(|(k, v)| k.len() + v.len())
        .sum()
}

/// `json.Marshal` of a `metav1.LabelSelector` (`omitempty` on both lists).
fn label_selector_json(s: &LabelSelector) -> String {
    let mut parts = Vec::new();
    if let Some(m) = s.match_labels.as_ref().filter(|m| !m.is_empty()) {
        parts.push(format!("\"matchLabels\":{}", json_string_map(m)));
    }
    if !s.match_expressions.is_empty() {
        let exprs: Vec<String> = s
            .match_expressions
            .iter()
            .map(|r| {
                let values = if r.values.is_empty() {
                    String::new()
                } else {
                    format!(",\"values\":{}", json_string_list(&r.values))
                };
                format!(
                    "{{\"key\":{},\"operator\":{}{values}}}",
                    json_quote(&r.key),
                    json_quote(&r.operator)
                )
            })
            .collect();
        parts.push(format!("\"matchExpressions\":[{}]", exprs.join(",")));
    }
    format!("{{{}}}", parts.join(","))
}

// ---------------------------------------------------------------------------
// Shared field rules.
// ---------------------------------------------------------------------------

/// The `driverName` / `provisioner` rule: required, and a qualified name once lower-cased.
fn validate_provisioner(provisioner: &str, path: &FieldPath) -> ErrorList {
    if provisioner.is_empty() {
        return FieldError::required(path, "").into();
    }
    validate_qualified_name(&provisioner.to_lowercase(), path)
}

/// `validateParameters`.
fn validate_parameters(
    params: Option<&BTreeMap<String, String>>,
    allow_empty: bool,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let len = params.map_or(0, BTreeMap::len);
    if len > MAX_PROVISIONER_PARAMETER_LEN {
        errs.push(FieldError::too_long(
            path,
            len_i64(MAX_PROVISIONER_PARAMETER_LEN),
        ));
        return errs;
    }
    if params.is_some_and(|p| p.contains_key("")) {
        errs.push(FieldError::invalid(path, "", "field can not be empty."));
    }
    if map_size(params) > MAX_PROVISIONER_PARAMETER_SIZE {
        errs.push(FieldError::too_long(
            path,
            len_i64(MAX_PROVISIONER_PARAMETER_SIZE),
        ));
    }
    if !allow_empty && len == 0 {
        errs.push(FieldError::required(
            path,
            "must contain at least one key/value pair",
        ));
    }
    errs
}

/// `core/validation.ValidateCSIDriverName`: required, at most 63 bytes and a
/// DNS-1123 subdomain once lower-cased.
fn validate_csi_driver_name(name: &str, path: &FieldPath) -> ErrorList {
    if name.is_empty() {
        return FieldError::required(path, "").into();
    }
    let mut errs = ErrorList::new();
    if name.len() > CSI_DRIVER_NAME_MAX_LENGTH {
        errs.push(FieldError::too_long(
            path,
            len_i64(CSI_DRIVER_NAME_MAX_LENGTH),
        ));
    }
    errs.append(invalid_each(
        path,
        name,
        is_dns1123_subdomain(&name.to_lowercase()),
    ));
    errs
}

// ---------------------------------------------------------------------------
// StorageClass.
// ---------------------------------------------------------------------------

/// `ValidateTopologySelectorTerm`: the `key -> values` map of the term and
/// its errors.
fn validate_topology_selector_term(
    term: &TopologySelectorTerm,
    path: &FieldPath,
) -> (BTreeMap<String, BTreeSet<String>>, ErrorList) {
    let mut errs = ErrorList::new();
    let mut expr_map = BTreeMap::new();
    let exprs = path.child("matchLabelExpressions");
    for (i, req) in term.match_label_expressions.iter().enumerate() {
        let ip = exprs.index(i);
        let values = req.values.as_deref().unwrap_or_default();
        let vp = ip.child("values");
        if values.is_empty() {
            errs.push(FieldError::required(&vp, ""));
        }
        let mut set = BTreeSet::new();
        for (j, v) in values.iter().enumerate() {
            if !set.insert(v.clone()) {
                errs.push(FieldError::duplicate(&vp.index(j), v));
            }
        }
        errs.append(validate_label_name(&req.key, &ip.child("key")));
        if expr_map.insert(req.key.clone(), set).is_some() {
            errs.push(FieldError::duplicate(&ip.child("key"), &req.key));
        }
    }
    (expr_map, errs)
}

/// `validateAllowedTopologies`: every term valid and no two terms equal.
/// Uses a deduplicated `BTreeSet` and bounds error accumulation to prevent
/// quadratic memory/CPU blowups on adversarial inputs (e.g. hundreds of
/// repeated empty terms).
fn validate_allowed_topologies(terms: &[TopologySelectorTerm], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut seen: BTreeSet<BTreeMap<String, BTreeSet<String>>> = BTreeSet::new();
    for (i, term) in terms.iter().enumerate() {
        let ip = path.index(i);
        let (expr_map, term_errs) = validate_topology_selector_term(term, &ip);
        for e in term_errs {
            if errs.len() < MAX_TOPOLOGY_VALIDATION_ERRORS {
                errs.push(e);
            }
        }
        if (expr_map.is_empty() || !seen.insert(expr_map))
            && errs.len() < MAX_TOPOLOGY_VALIDATION_ERRORS
        {
            errs.push(FieldError::duplicate(
                &ip.child("matchLabelExpressions"),
                "",
            ));
        }
        if errs.len() >= MAX_TOPOLOGY_VALIDATION_ERRORS {
            break;
        }
    }
    errs
}

/// `storageClassStrategy.Validate` followed by the declarative
/// `Validate_StorageClass` of a create (`provisioner` is `+k8s:required`).
#[must_use]
pub fn validate_storage_class(sc: &StorageClass) -> ErrorList {
    let mut errs = validate_storage_class_handwritten(sc);
    if sc.provisioner.is_empty() {
        errs.push(FieldError::required(&FieldPath::new("provisioner"), ""));
    }
    errs
}

/// The handwritten `ValidateStorageClass`: since v1.38 it checks only the
/// format of `provisioner`; its presence is enforced declaratively.
fn validate_storage_class_handwritten(sc: &StorageClass) -> ErrorList {
    let mut errs =
        validate_object_meta(&sc.metadata, false, name_is_dns_subdomain, &metadata_path());
    if !sc.provisioner.is_empty() {
        errs.append(validate_provisioner(
            &sc.provisioner,
            &FieldPath::new("provisioner"),
        ));
    }
    errs.append(validate_parameters(
        sc.parameters.as_ref(),
        true,
        &FieldPath::new("parameters"),
    ));
    if let Some(p) = sc.reclaim_policy.as_deref().filter(|p| !p.is_empty()) {
        if p != "Delete" && p != "Retain" {
            errs.push(FieldError::not_supported(
                &FieldPath::new("reclaimPolicy"),
                p,
                &["Delete", "Retain"],
            ));
        }
    }
    let mode_path = FieldPath::new("volumeBindingMode");
    match sc.volume_binding_mode.as_deref() {
        None => errs.push(FieldError::required(&mode_path, "")),
        Some("Immediate" | "WaitForFirstConsumer") => {}
        Some(m) => errs.push(FieldError::not_supported(
            &mode_path,
            m,
            &["Immediate", "WaitForFirstConsumer"],
        )),
    }
    errs.append(validate_allowed_topologies(
        &sc.allowed_topologies,
        &FieldPath::new("allowedTopologies"),
    ));
    errs
}

/// `storageClassStrategy.ValidateUpdate` followed by the declarative
/// `Validate_StorageClass` of an update, in upstream's error order:
/// `provisioner`, `parameters`, `reclaimPolicy` and `volumeBindingMode` are
/// immutable.
///
/// Declarative rules skip an unchanged field, so a stored empty
/// `provisioner` stays updatable, while clearing a set one reports both the
/// immutable and the required error.
#[must_use]
pub fn validate_storage_class_update(new: &StorageClass, old: &StorageClass) -> ErrorList {
    let mut errs = validate_storage_class_handwritten(new);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &metadata_path(),
    ));
    if new.provisioner != old.provisioner {
        let path = FieldPath::new("provisioner");
        errs.push(FieldError::immutable(&path, BadValue::Null));
        if new.provisioner.is_empty() {
            errs.push(FieldError::required(&path, ""));
        }
    }
    let empty = BTreeMap::new();
    errs.append(validate_declared_immutable(
        new.parameters.as_ref().unwrap_or(&empty),
        old.parameters.as_ref().unwrap_or(&empty),
        &FieldPath::new("parameters"),
    ));
    errs.append(validate_declared_immutable(
        &new.reclaim_policy,
        &old.reclaim_policy,
        &FieldPath::new("reclaimPolicy"),
    ));
    errs.append(validate_declared_immutable(
        &new.volume_binding_mode,
        &old.volume_binding_mode,
        &FieldPath::new("volumeBindingMode"),
    ));
    errs
}

// ---------------------------------------------------------------------------
// VolumeAttachment.
// ---------------------------------------------------------------------------

/// `validateVolumeAttachmentSource` with optional inline-spec skip (used ONLY
/// for finalizer removal on a deleting R1-era `VolumeAttachment` whose `spec`
/// is unchanged).
fn validate_volume_attachment_source_with(
    src: &VolumeAttachmentSource,
    path: &FieldPath,
    allow_legacy_empty_inline_spec: bool,
) -> ErrorList {
    const EXACTLY_ONE: &str =
        "must specify exactly one of inlineVolumeSpec and persistentVolumeName";
    match (
        &src.inline_volume_spec,
        src.persistent_volume_name.as_deref(),
    ) {
        (None, None) => FieldError::required(path, EXACTLY_ONE).into(),
        (Some(_), Some(_)) => FieldError::forbidden(path, EXACTLY_ONE).into(),
        (None, Some("")) => FieldError::required(
            &path.child("persistentVolumeName"),
            "must specify non empty persistentVolumeName",
        )
        .into(),
        (Some(_), None) if allow_legacy_empty_inline_spec => ErrorList::new(),
        (Some(spec), None) => rk_api_core::validation::validate_inline_persistent_volume_spec(
            spec,
            &path.child("inlineVolumeSpec"),
        ),
        (None, Some(_)) => ErrorList::new(),
    }
}

/// `validateVolumeError`.
fn validate_volume_error(e: Option<&VolumeError>, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(e) = e else {
        return errs;
    };
    if e.message.len() > MAX_VOLUME_ERROR_MESSAGE_SIZE {
        errs.push(FieldError::too_long(
            &path.child("message"),
            len_i64(MAX_VOLUME_ERROR_MESSAGE_SIZE),
        ));
    }
    if let Some(code) = e.error_code.filter(|c| *c < 0) {
        errs.push(FieldError::invalid(
            &path.child("errorCode"),
            code,
            inclusive_range_error(0, i64::from(i32::MAX)),
        ));
    }
    errs
}

/// `validateVolumeAttachmentStatus`.
fn validate_volume_attachment_status(s: &VolumeAttachmentStatus, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    if map_size(s.attachment_metadata.as_ref()) > MAX_ATTACHED_VOLUME_METADATA_SIZE {
        errs.push(FieldError::too_long(
            &path.child("attachmentMetadata"),
            len_i64(MAX_ATTACHED_VOLUME_METADATA_SIZE),
        ));
    }
    errs.append(validate_volume_error(
        s.attach_error.as_deref(),
        &path.child("attachError"),
    ));
    errs.append(validate_volume_error(
        s.detach_error.as_deref(),
        &path.child("detachError"),
    ));
    errs
}

/// `ValidateVolumeAttachment`.
#[must_use]
pub fn validate_volume_attachment(va: &VolumeAttachment) -> ErrorList {
    validate_volume_attachment_inner(va, false)
}

fn validate_volume_attachment_inner(
    va: &VolumeAttachment,
    allow_legacy_empty_inline_spec: bool,
) -> ErrorList {
    let mut errs =
        validate_object_meta(&va.metadata, false, name_is_dns_subdomain, &metadata_path());
    let sp = FieldPath::new("spec");
    errs.append(validate_csi_driver_name(
        &va.spec.attacher,
        &sp.child("attacher"),
    ));
    errs.append(validate_volume_attachment_source_with(
        &va.spec.source,
        &sp.child("source"),
        allow_legacy_empty_inline_spec,
    ));
    errs.append(invalid_each(
        &sp.child("nodeName"),
        &va.spec.node_name,
        name_is_dns_subdomain(&va.spec.node_name, false),
    ));
    errs.append(validate_volume_attachment_status(
        &va.status,
        &FieldPath::new("status"),
    ));
    if let Some(pv) = va.spec.source.persistent_volume_name.as_deref() {
        errs.append(invalid_each(
            &sp.child("source").child("persistentVolumeName"),
            pv,
            name_is_dns_subdomain(pv, false),
        ));
    }
    errs
}

/// `rest.BeforeUpdate` common-field validation followed by
/// `ValidateVolumeAttachmentUpdate` (main and `/status` strategies): the
/// object's identity is unchanged, it stays valid and `spec` is immutable.
///
/// Upgrade cleanup path: a deleting (`deletionTimestamp` set) pre-R2
/// `VolumeAttachment` whose `spec` is unchanged may still remove its
/// finalizers even if its stored `spec.source.inlineVolumeSpec` would be
/// rejected on `CREATE`.
#[must_use]
pub fn validate_volume_attachment_update(
    new: &VolumeAttachment,
    old: &VolumeAttachment,
) -> ErrorList {
    let mut errs = validate_common_update_fields(&new.metadata, &old.metadata);
    let deleting_unchanged_spec = old.metadata.deletion_timestamp.is_some()
        && new.metadata.deletion_timestamp.is_some()
        && semantic_eq(&new.spec, &old.spec);
    errs.append(validate_volume_attachment_inner(
        new,
        deleting_unchanged_spec,
    ));
    errs.append(validate_immutable_field_semantic(
        &new.spec,
        &old.spec,
        &FieldPath::new("spec"),
        || BadValue::Null,
    ));
    errs
}

// ---------------------------------------------------------------------------
// CSINode.
// ---------------------------------------------------------------------------

/// `validateCSINodeDriver`.
fn validate_csi_node_driver(
    d: &CSINodeDriver,
    seen: &mut BTreeSet<String>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = validate_csi_driver_name(&d.name, &path.child("name"));
    let id_path = path.child("nodeID");
    if d.node_id.is_empty() {
        errs.push(FieldError::required(&id_path, ""));
    }
    if d.node_id.len() > CSI_NODE_ID_MAX_LENGTH {
        errs.push(FieldError::invalid(
            &id_path,
            &d.node_id,
            format!("must be {CSI_NODE_ID_MAX_LENGTH} characters or less"),
        ));
    }
    if let Some(count) = d.allocatable.as_deref().and_then(|a| a.count) {
        errs.append(validate_nonnegative_field(
            i64::from(count),
            &path.child("allocatable").child("count"),
        ));
    }
    if !seen.insert(d.name.clone()) {
        errs.push(FieldError::duplicate(&path.child("name"), &d.name));
    }
    let mut keys = BTreeSet::new();
    for key in d.topology_keys.iter().flatten() {
        if key.is_empty() {
            errs.push(FieldError::required(path, ""));
        }
        if !keys.insert(key.as_str()) {
            errs.push(FieldError::duplicate(path, key));
        }
        errs.append(validate_qualified_name(key, path));
    }
    errs
}

/// `ValidateCSINode`: the name is a node name; drivers are valid and
/// distinct.
#[must_use]
pub fn validate_csi_node(n: &CSINode) -> ErrorList {
    let mut errs =
        validate_object_meta(&n.metadata, false, name_is_dns_subdomain, &metadata_path());
    let dp = FieldPath::new("spec").child("drivers");
    let mut seen = BTreeSet::new();
    for (i, d) in n.spec.drivers.iter().flatten().enumerate() {
        errs.append(validate_csi_node_driver(d, &mut seen, &dp.index(i)));
    }
    errs
}

/// `rest.BeforeUpdate` common-field validation followed by
/// `ValidateCSINodeUpdate`: a driver kept across the update may only change
/// its `allocatable` (`MutableCSINodeAllocatableCount`). The comparison is
/// `apiequality.Semantic.DeepEqual`: an absent `topologyKeys` equals `[]`.
#[must_use]
pub fn validate_csi_node_update(new: &CSINode, old: &CSINode) -> ErrorList {
    let mut errs = validate_common_update_fields(&new.metadata, &old.metadata);
    errs.append(validate_csi_node(new));
    let dp = FieldPath::new("spec").child("drivers");
    for o in old.spec.drivers.iter().flatten() {
        for n in new.spec.drivers.iter().flatten() {
            let keys_eq = o.topology_keys.as_deref().unwrap_or_default()
                == n.topology_keys.as_deref().unwrap_or_default();
            if o.name == n.name && (o.node_id != n.node_id || !keys_eq) {
                errs.push(FieldError::immutable(&dp, BadValue::Omitted));
            }
        }
    }
    errs
}

/// `validateStorageHealthCondition`.
fn validate_storage_health_condition(c: &StorageHealthCondition, path: &FieldPath) -> ErrorList {
    const STATUSES: [&str; 2] = ["Degraded", "Unreachable"];
    const ACCESS_MODES: [&str; 4] = [
        "ReadOnlyMany",
        "ReadWriteMany",
        "ReadWriteOnce",
        "ReadWriteOncePod",
    ];
    let mut errs = ErrorList::new();
    if !STATUSES.contains(&c.status.as_str()) {
        errs.push(FieldError::not_supported(
            &path.child("status"),
            &c.status,
            &STATUSES,
        ));
    }
    let rp = path.child("reason");
    if c.reason.is_empty() {
        errs.push(FieldError::required(&rp, ""));
    } else {
        if !is_valid_condition_reason(&c.reason) {
            errs.push(FieldError::invalid(
                &rp,
                &c.reason,
                "a condition reason must start with alphabetic character, optionally followed by a string of alphanumeric characters or '_,:', and must end with an alphanumeric character or '_' (e.g. 'my_name',  or 'MY_NAME',  or 'MyName',  or 'ReasonA,ReasonB',  or 'ReasonA:ReasonB', regex used for validation is '[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?')",
            ));
        }
        if c.reason.len() > 256 {
            errs.push(FieldError::too_long(&rp, 256));
        }
    }
    if c.message.len() > 1024 {
        errs.push(FieldError::too_long(&path.child("message"), 1024));
    }
    if let Some(m) = c.access_mode.as_deref() {
        if !ACCESS_MODES.contains(&m) {
            errs.push(FieldError::not_supported(
                &path.child("accessMode"),
                m,
                &ACCESS_MODES,
            ));
        }
    }
    if let Some(m) = c.volume_mode.as_deref() {
        if m != "Filesystem" && m != "Block" {
            errs.push(FieldError::not_supported(
                &path.child("volumeMode"),
                m,
                &["Filesystem", "Block"],
            ));
        }
    }
    errs
}

/// `metav1validation.IsValidConditionReason`
/// (`[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?`).
fn is_valid_condition_reason(s: &str) -> bool {
    let b = s.as_bytes();
    let (Some(first), Some(last)) = (b.first(), b.last()) else {
        return false;
    };
    first.is_ascii_alphabetic()
        && (last.is_ascii_alphanumeric() || *last == b'_')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_,:".contains(c))
}

/// `validateStorageHealth`.
fn validate_storage_health(h: &StorageHealth, path: &FieldPath) -> ErrorList {
    let mut errs = validate_csi_driver_name(&h.name, &path.child("name"));
    let cp = path.child("healthConditions");
    if h.health_conditions.len() > MAX_STORAGE_HEALTH_CONDITIONS {
        errs.push(FieldError::too_many(
            &cp,
            len_i64(h.health_conditions.len()),
            len_i64(MAX_STORAGE_HEALTH_CONDITIONS),
        ));
        return errs;
    }
    for (i, c) in h.health_conditions.iter().enumerate() {
        errs.append(validate_storage_health_condition(c, &cp.index(i)));
    }
    errs
}

/// `ValidateCSINodeStatusUpdate`.
#[must_use]
pub fn validate_csi_node_status_update(new: &CSINode, old: &CSINode) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    let path = FieldPath::new("status").child("storageHealth");
    let mut seen = BTreeSet::new();
    for (i, h) in new.status.storage_health.iter().enumerate() {
        let ip = path.index(i);
        if !seen.insert(h.name.as_str()) {
            errs.push(FieldError::duplicate(&ip, &h.name));
        }
        errs.append(validate_storage_health(h, &ip));
    }
    errs
}

// ---------------------------------------------------------------------------
// CSIDriver.
// ---------------------------------------------------------------------------

/// `validateTokenRequests`.
fn validate_token_requests(reqs: &[TokenRequest], path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut audiences = BTreeSet::new();
    for (i, r) in reqs.iter().enumerate() {
        let p = path.index(i);
        if !audiences.insert(r.audience.as_str()) {
            errs.push(FieldError::duplicate(&p.child("audience"), &r.audience));
            continue;
        }
        let Some(exp) = r.expiration_seconds else {
            continue;
        };
        let ep = p.child("expirationSeconds");
        if exp < 600 {
            errs.push(FieldError::invalid(
                &ep,
                exp,
                "may not specify a duration less than 10 minutes",
            ));
        }
        if exp > 1 << 32 {
            errs.push(FieldError::invalid(
                &ep,
                exp,
                "may not specify a duration larger than 2^32 seconds",
            ));
        }
    }
    errs
}

/// `validateCSIDriverSpec`.
fn validate_csi_driver_spec(spec: &CSIDriverSpec, path: &FieldPath) -> ErrorList {
    const FS_GROUP_POLICIES: [&str; 3] = ["File", "None", "ReadWriteOnceWithFSType"];
    let mut errs = ErrorList::new();
    for (name, unset) in [
        ("attachRequired", spec.attach_required.is_none()),
        ("podInfoOnMount", spec.pod_info_on_mount.is_none()),
        ("storageCapacity", spec.storage_capacity.is_none()),
    ] {
        if unset {
            errs.push(FieldError::required(&path.child(name), ""));
        }
    }
    if let Some(p) = spec.fs_group_policy.as_deref() {
        if !FS_GROUP_POLICIES.contains(&p) {
            errs.push(FieldError::not_supported(
                &path.child("fsGroupPolicy"),
                p,
                &FS_GROUP_POLICIES,
            ));
        }
    }
    errs.append(validate_token_requests(
        &spec.token_requests,
        &path.child("tokenRequests"),
    ));
    for mode in &spec.volume_lifecycle_modes {
        if mode != "Persistent" && mode != "Ephemeral" {
            errs.push(FieldError::not_supported(
                &path.child("volumeLifecycleModes"),
                mode,
                &["Persistent", "Ephemeral"],
            ));
        }
    }
    if spec.se_linux_mount.is_none() {
        errs.push(FieldError::required(&path.child("seLinuxMount"), ""));
    }
    if let Some(period) = spec
        .node_allocatable_update_period_seconds
        .filter(|p| *p < 10)
    {
        errs.push(FieldError::invalid(
            &path.child("nodeAllocatableUpdatePeriodSeconds"),
            period,
            "must be greater than or equal to 10 seconds",
        ));
    }
    if let Some(v) = spec.service_account_token_in_secrets {
        if spec.token_requests.is_empty() {
            errs.push(FieldError::invalid(
                &path.child("serviceAccountTokenInSecrets"),
                v,
                "serviceAccountTokenInSecrets is set but no tokenRequests are specified",
            ));
        }
    }
    if spec.prevent_pod_scheduling_if_missing.is_none() {
        errs.push(FieldError::required(
            &path.child("preventPodSchedulingIfMissing"),
            "",
        ));
    }
    errs
}

/// `ValidateCSIDriver`.
#[must_use]
pub fn validate_csi_driver(d: &CSIDriver) -> ErrorList {
    let mut errs =
        validate_object_meta(&d.metadata, false, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_csi_driver_spec(&d.spec, &FieldPath::new("spec")));
    errs
}

/// `ValidateCSIDriverUpdate`: `attachRequired` and `volumeLifecycleModes`
/// are immutable.
#[must_use]
pub fn validate_csi_driver_update(new: &CSIDriver, old: &CSIDriver) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    let sp = FieldPath::new("spec");
    errs.append(validate_csi_driver_spec(&new.spec, &sp));
    errs.append(validate_immutable_field(
        &new.spec.attach_required,
        &old.spec.attach_required,
        &sp.child("attachRequired"),
        || {
            new.spec
                .attach_required
                .map_or(BadValue::Null, BadValue::Bool)
        },
    ));
    errs.append(validate_declared_immutable(
        &new.spec.volume_lifecycle_modes,
        &old.spec.volume_lifecycle_modes,
        &sp.child("volumeLifecycleModes"),
    ));
    errs
}

// ---------------------------------------------------------------------------
// CSIStorageCapacity.
// ---------------------------------------------------------------------------

/// `ValidateNonnegativeQuantity`.
fn validate_nonnegative_quantity(q: &Quantity, path: &FieldPath) -> ErrorList {
    if q.as_str().starts_with('-') && !q.is_zero() {
        return FieldError::invalid(path, q.as_str(), IS_NEGATIVE_ERROR_MSG).into();
    }
    ErrorList::new()
}

/// `ValidateCSIStorageCapacity` with the create options
/// (`AllowInvalidLabelValueInSelector: false`).
#[must_use]
pub fn validate_csi_storage_capacity(c: &CSIStorageCapacity) -> ErrorList {
    validate_csi_storage_capacity_with_options(c, LabelSelectorValidationOptions::default())
}

/// `ValidateCSIStorageCapacity(capacity, opts)`.
#[must_use]
pub fn validate_csi_storage_capacity_with_options(
    c: &CSIStorageCapacity,
    opts: LabelSelectorValidationOptions,
) -> ErrorList {
    let mut errs = validate_object_meta(&c.metadata, true, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_label_selector_with_options(
        c.node_topology.as_deref(),
        opts,
        &FieldPath::new("nodeTopology"),
    ));
    let class_path = FieldPath::new("storageClassName");
    if c.storage_class_name.is_empty() {
        errs.push(FieldError::required(&class_path, ""));
    } else {
        errs.append(invalid_each(
            &class_path,
            &c.storage_class_name,
            name_is_dns_subdomain(&c.storage_class_name, false),
        ));
    }
    if let Some(q) = &c.capacity {
        errs.append(validate_nonnegative_quantity(
            q,
            &FieldPath::new("capacity"),
        ));
    }
    errs
}

/// `csiStorageCapacityStrategy.ValidateUpdate`: the object stays valid and
/// `nodeTopology` / `storageClassName` are immutable.
///
/// * The selector options come from the **stored** object
///   (`hasInvalidLabelValueInLabelSelector(old)`): a legacy `nodeTopology`
///   whose `matchExpressions` values are not valid label values stays
///   updatable (e.g. its `capacity`).
/// * `nodeTopology` is compared with `apiequality.Semantic.DeepEqual`: an
///   omitted `matchLabels` equals `{}`.
#[must_use]
pub fn validate_csi_storage_capacity_update(
    new: &CSIStorageCapacity,
    old: &CSIStorageCapacity,
) -> ErrorList {
    let opts = LabelSelectorValidationOptions {
        allow_invalid_label_value_in_selector: label_selector_has_invalid_label_value(
            old.node_topology.as_deref(),
        ),
    };
    let mut errs = validate_csi_storage_capacity_with_options(new, opts);
    errs.append(validate_object_meta_update(
        &new.metadata,
        &old.metadata,
        &metadata_path(),
    ));
    if !rk_api_meta::semantic::semantic_eq(&new.node_topology, &old.node_topology) {
        errs.push(FieldError::invalid(
            &FieldPath::new("nodeTopology"),
            new.node_topology.as_deref().map_or(BadValue::Null, |s| {
                BadValue::GoSyntax(label_selector_json(s))
            }),
            FIELD_IMMUTABLE_ERROR_MSG,
        ));
    }
    if new.storage_class_name != old.storage_class_name {
        errs.push(FieldError::invalid(
            &FieldPath::new("storageClassName"),
            &new.storage_class_name,
            FIELD_IMMUTABLE_ERROR_MSG,
        ));
    }
    errs
}

// ---------------------------------------------------------------------------
// VolumeAttributesClass.
// ---------------------------------------------------------------------------

/// `ValidateVolumeAttributesClass`.
#[must_use]
pub fn validate_volume_attributes_class(c: &VolumeAttributesClass) -> ErrorList {
    let mut errs =
        validate_object_meta(&c.metadata, false, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_provisioner(
        &c.driver_name,
        &FieldPath::new("driverName"),
    ));
    errs.append(validate_parameters(
        c.parameters.as_ref(),
        false,
        &FieldPath::new("parameters"),
    ));
    errs
}

/// `ValidateVolumeAttributesClassUpdate`: `driverName` and `parameters`
/// cannot change.
#[must_use]
pub fn validate_volume_attributes_class_update(
    new: &VolumeAttributesClass,
    old: &VolumeAttributesClass,
) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    if new.driver_name != old.driver_name {
        errs.push(FieldError::forbidden(
            &FieldPath::new("driverName"),
            "updates to driverName are forbidden.",
        ));
    }
    let empty = BTreeMap::new();
    if new.parameters.as_ref().unwrap_or(&empty) != old.parameters.as_ref().unwrap_or(&empty) {
        errs.push(FieldError::forbidden(
            &FieldPath::new("parameters"),
            "updates to parameters are forbidden.",
        ));
    }
    errs.append(validate_volume_attributes_class(new));
    errs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defaults::{apply_defaults_csi_driver, apply_defaults_storage_class};
    use rk_api_core::core_v1::TopologySelectorLabelRequirement;

    fn bodies(errs: &ErrorList) -> Vec<String> {
        errs.iter()
            .map(|e| format!("{}: {}", e.field, e.body()))
            .collect()
    }

    fn sc(name: &str) -> StorageClass {
        let mut sc = StorageClass::default();
        sc.metadata.name = name.to_owned();
        sc.metadata.resource_version = "1".to_owned();
        sc.provisioner = "example.com/prov".to_owned();
        apply_defaults_storage_class(&mut sc);
        sc
    }

    #[test]
    fn storage_class_create_rules() {
        assert_eq!(
            bodies(&validate_storage_class(&sc("fast"))),
            Vec::<String>::new()
        );
        let mut bad = sc("fast");
        bad.provisioner = String::new();
        bad.reclaim_policy = Some("Recycle".to_owned());
        bad.volume_binding_mode = Some("Later".to_owned());
        assert_eq!(
            bodies(&validate_storage_class(&bad)),
            [
                "reclaimPolicy: Unsupported value: \"Recycle\": supported values: \"Delete\", \"Retain\"",
                "volumeBindingMode: Unsupported value: \"Later\": supported values: \"Immediate\", \"WaitForFirstConsumer\"",
                "provisioner: Required value",
            ]
        );
    }

    #[test]
    fn storage_class_topologies() {
        let term = |key: &str, values: &[&str]| TopologySelectorTerm {
            match_label_expressions: vec![TopologySelectorLabelRequirement {
                key: key.to_owned(),
                values: Some(values.iter().map(|v| (*v).to_owned()).collect()),
            }],
        };
        let mut c = sc("fast");
        c.allowed_topologies = vec![term("zone", &["a", "b"]), term("zone", &["b", "a"])];
        assert_eq!(
            bodies(&validate_storage_class(&c)),
            ["allowedTopologies[1].matchLabelExpressions: Duplicate value: \"\""]
        );
        c.allowed_topologies = vec![term("zone", &["a", "a"])];
        assert_eq!(
            bodies(&validate_storage_class(&c)),
            ["allowedTopologies[0].matchLabelExpressions[0].values[1]: Duplicate value: \"a\""]
        );
    }

    #[test]
    fn storage_class_repeated_empty_topologies_are_linear_and_bounded() {
        let mut c = sc("many-empty");
        c.allowed_topologies = vec![TopologySelectorTerm::default(); 1000];
        let start = std::time::Instant::now();
        let errs = validate_storage_class(&c);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "topology validation took too long: {:?}",
            start.elapsed()
        );
        assert!(!errs.is_empty(), "empty topology terms must be rejected");
        assert!(
            errs.len() <= MAX_TOPOLOGY_VALIDATION_ERRORS,
            "error count {} exceeded bound {}",
            errs.len(),
            MAX_TOPOLOGY_VALIDATION_ERRORS
        );
    }

    #[test]
    fn storage_class_update_keeps_fields_immutable() {
        let old = sc("fast");
        let mut new = old.clone();
        new.allow_volume_expansion = Some(true);
        assert_eq!(
            bodies(&validate_storage_class_update(&new, &old)),
            Vec::<String>::new()
        );
        new.provisioner = "other.io/prov".to_owned();
        new.parameters = Some([("a".to_owned(), "b".to_owned())].into_iter().collect());
        new.reclaim_policy = Some("Retain".to_owned());
        assert_eq!(
            bodies(&validate_storage_class_update(&new, &old)),
            [
                "provisioner: Invalid value: null: field is immutable",
                "parameters: Invalid value: null: field is immutable",
                "reclaimPolicy: Invalid value: null: field is immutable",
            ]
        );
    }

    /// The `provisioner` cases of upstream's v1.38
    /// `testDeclarativeValidateUpdate`, plus the unchanged-empty ratchet.
    #[test]
    fn storage_class_update_provisioner_set_and_unset() {
        const IMMUTABLE: &str = "provisioner: Invalid value: null: field is immutable";
        let set = sc("fast");
        let mut unset = set.clone();
        unset.provisioner = String::new();

        // Set to unset: both errors, immutable first.
        assert_eq!(
            bodies(&validate_storage_class_update(&unset, &set)),
            [IMMUTABLE, "provisioner: Required value"]
        );
        // Unset to set.
        assert_eq!(
            bodies(&validate_storage_class_update(&set, &unset)),
            [IMMUTABLE]
        );
        // Unchanged: a stored empty provisioner does not block other edits...
        let mut edited = unset.clone();
        edited.allow_volume_expansion = Some(true);
        assert_eq!(
            bodies(&validate_storage_class_update(&edited, &unset)),
            Vec::<String>::new()
        );
        // ...but the handwritten format check is not ratcheted.
        let mut malformed = set;
        malformed.provisioner = "kubernetes.io/invalid/provisioner".to_owned();
        let errs = validate_storage_class_update(&malformed, &malformed);
        assert!(errs.contains(FieldErrorType::Invalid, "provisioner"));
    }

    fn va(name: &str) -> VolumeAttachment {
        let mut va = VolumeAttachment::default();
        va.metadata.name = name.to_owned();
        va.metadata.resource_version = "1".to_owned();
        va.spec.attacher = "csi.example.com".to_owned();
        va.spec.node_name = "node-1".to_owned();
        va.spec.source.persistent_volume_name = Some("pv-1".to_owned());
        va
    }

    #[test]
    fn volume_attachment_rules() {
        assert_eq!(
            bodies(&validate_volume_attachment(&va("a"))),
            Vec::<String>::new()
        );
        let mut bad = va("a");
        bad.spec.attacher = String::new();
        bad.spec.source.persistent_volume_name = None;
        bad.spec.node_name = "Bad_Node".to_owned();
        let errs = validate_volume_attachment(&bad);
        assert!(errs.contains(FieldErrorType::Required, "spec.attacher"));
        assert!(errs.contains(FieldErrorType::Required, "spec.source"));
        assert!(errs.contains(FieldErrorType::Invalid, "spec.nodeName"));

        let old = va("a");
        let mut new = old.clone();
        new.spec.node_name = "node-2".to_owned();
        assert_eq!(
            bodies(&validate_volume_attachment_update(&new, &old)),
            ["spec: Invalid value: null: field is immutable"]
        );
        let mut status = old.clone();
        status.status.attach_error = Some(Box::new(VolumeError {
            error_code: Some(-1),
            ..VolumeError::default()
        }));
        assert_eq!(
            bodies(&validate_volume_attachment_update(&status, &old)),
            [
                "status.attachError.errorCode: Invalid value: -1: must be between 0 and 2147483647, inclusive"
            ]
        );

        // Empty inlineVolumeSpec must be rejected (requires accessModes + CSI source).
        let mut empty_inline = va("inline-empty");
        empty_inline.spec.source.persistent_volume_name = None;
        empty_inline.spec.source.inline_volume_spec = Some(Box::default());
        let errs = validate_volume_attachment(&empty_inline);
        assert!(errs.contains(
            FieldErrorType::Required,
            "spec.source.inlineVolumeSpec.accessModes"
        ));
        assert!(errs.contains(FieldErrorType::Required, "spec.source.inlineVolumeSpec.csi"));

        // Valid CSI inlineVolumeSpec passes validation.
        let mut good_inline = va("inline-ok");
        good_inline.spec.source.persistent_volume_name = None;
        let mut pv_spec = rk_api_core::core_v1::PersistentVolumeSpec {
            access_modes: vec!["ReadWriteOnce".to_owned()],
            ..rk_api_core::core_v1::PersistentVolumeSpec::default()
        };
        pv_spec.persistent_volume_source.csi =
            Some(Box::new(rk_api_core::core_v1::CSIPersistentVolumeSource {
                driver: "csi.example.com".to_owned(),
                volume_handle: "vol-inline-1".to_owned(),
                ..rk_api_core::core_v1::CSIPersistentVolumeSource::default()
            }));
        good_inline.spec.source.inline_volume_spec = Some(Box::new(pv_spec));
        assert_eq!(
            bodies(&validate_volume_attachment(&good_inline)),
            Vec::<String>::new()
        );
    }

    #[test]
    fn csi_driver_rules() {
        let mut d = CSIDriver::default();
        d.metadata.name = "csi.example.com".to_owned();
        d.metadata.resource_version = "1".to_owned();
        apply_defaults_csi_driver(&mut d);
        assert_eq!(bodies(&validate_csi_driver(&d)), Vec::<String>::new());
        let mut bad = d.clone();
        bad.spec.fs_group_policy = Some("Sometimes".to_owned());
        bad.spec.token_requests = vec![
            TokenRequest {
                audience: "a".to_owned(),
                expiration_seconds: Some(5),
            },
            TokenRequest {
                audience: "a".to_owned(),
                expiration_seconds: None,
            },
        ];
        assert_eq!(
            bodies(&validate_csi_driver(&bad)),
            [
                "spec.fsGroupPolicy: Unsupported value: \"Sometimes\": supported values: \"File\", \"None\", \"ReadWriteOnceWithFSType\"",
                "spec.tokenRequests[0].expirationSeconds: Invalid value: 5: may not specify a duration less than 10 minutes",
                "spec.tokenRequests[1].audience: Duplicate value: \"a\"",
            ]
        );
        // v1.38 fixed the path (`spec.attachedRequired` before).
        let mut unset = d.clone();
        unset.spec.attach_required = None;
        assert_eq!(
            bodies(&validate_csi_driver(&unset)),
            ["spec.attachRequired: Required value"]
        );
        let mut new = d.clone();
        new.spec.attach_required = Some(false);
        new.spec.volume_lifecycle_modes = vec!["Ephemeral".to_owned()];
        assert_eq!(
            bodies(&validate_csi_driver_update(&new, &d)),
            [
                "spec.attachRequired: Invalid value: false: field is immutable",
                "spec.volumeLifecycleModes: Invalid value: null: field is immutable",
            ]
        );
    }

    #[test]
    fn csi_node_rules() {
        let driver = |name: &str, id: &str| CSINodeDriver {
            name: name.to_owned(),
            node_id: id.to_owned(),
            ..CSINodeDriver::default()
        };
        let mut n = CSINode::default();
        n.metadata.name = "node-1".to_owned();
        n.metadata.resource_version = "1".to_owned();
        n.spec.drivers = Some(vec![driver("a.io", "n1"), driver("a.io", "")]);
        assert_eq!(
            bodies(&validate_csi_node(&n)),
            [
                "spec.drivers[1].nodeID: Required value",
                "spec.drivers[1].name: Duplicate value: \"a.io\"",
            ]
        );
        let mut old = CSINode::default();
        old.metadata.name = "node-1".to_owned();
        old.metadata.resource_version = "1".to_owned();
        old.spec.drivers = Some(vec![driver("a.io", "n1")]);
        let mut new = old.clone();
        new.spec.drivers = Some(vec![driver("a.io", "n2")]);
        assert_eq!(
            bodies(&validate_csi_node_update(&new, &old)),
            ["spec.drivers: Invalid value: field is immutable"]
        );
    }

    #[test]
    fn capacity_and_attributes_class_rules() {
        let mut c = CSIStorageCapacity::default();
        c.metadata.name = "cap".to_owned();
        c.metadata.resource_version = "1".to_owned();
        c.metadata.namespace = "default".to_owned();
        c.storage_class_name = "fast".to_owned();
        c.capacity = Some(Quantity::parse("-1Gi").unwrap());
        assert_eq!(
            bodies(&validate_csi_storage_capacity(&c)),
            ["capacity: Invalid value: \"-1Gi\": must be greater than or equal to 0"]
        );
        c.capacity = None;
        let mut unnamed = c.clone();
        unnamed.storage_class_name = String::new();
        assert_eq!(
            bodies(&validate_csi_storage_capacity(&unnamed)),
            ["storageClassName: Required value"]
        );
        let mut new = c.clone();
        new.storage_class_name = "slow".to_owned();
        assert_eq!(
            bodies(&validate_csi_storage_capacity_update(&new, &c)),
            ["storageClassName: Invalid value: \"slow\": field is immutable"]
        );

        let mut vac = VolumeAttributesClass::default();
        vac.metadata.name = "gold".to_owned();
        vac.metadata.resource_version = "1".to_owned();
        vac.driver_name = "csi.example.com".to_owned();
        assert_eq!(
            bodies(&validate_volume_attributes_class(&vac)),
            ["parameters: Required value: must contain at least one key/value pair"]
        );
        vac.parameters = Some(
            [("iops".to_owned(), "100".to_owned())]
                .into_iter()
                .collect(),
        );
        let mut changed = vac.clone();
        changed.driver_name = "other.example.com".to_owned();
        assert_eq!(
            bodies(&validate_volume_attributes_class_update(&changed, &vac)),
            ["driverName: Forbidden: updates to driverName are forbidden."]
        );
    }

    /// P1-5: R1-era `VolumeAttachment` with an empty `inlineVolumeSpec` is
    /// rejected on CREATE and on non-deleting UPDATE, but allows finalizer
    /// removal while deleting when `spec` is unchanged (and still rejects spec
    /// mutations).
    #[test]
    fn volume_attachment_deleting_unchanged_spec_allows_finalizer_removal() {
        let mut old = VolumeAttachment::default();
        old.metadata.name = "r1-va".to_owned();
        old.metadata.resource_version = "1".to_owned();
        old.metadata.finalizers = vec!["external-attacher/csi".to_owned()];
        old.spec.attacher = "csi.example.com".to_owned();
        old.spec.node_name = "node-1".to_owned();
        old.spec.source.inline_volume_spec = Some(Box::default());

        // Strict on CREATE.
        assert!(!validate_volume_attachment(&old).is_empty());

        // Still rejected when NOT deleting.
        let mut live_upd = old.clone();
        live_upd.metadata.finalizers.clear();
        assert!(!validate_volume_attachment_update(&live_upd, &old).is_empty());

        // Deleting + unchanged spec + finalizer removal: allowed!
        old.metadata.deletion_timestamp = Some(rk_api_meta::Time::from_unix(1_700_000_000, 0));
        let mut del_upd = old.clone();
        del_upd.metadata.finalizers.clear();
        assert!(
            validate_volume_attachment_update(&del_upd, &old).is_empty(),
            "{:?}",
            bodies(&validate_volume_attachment_update(&del_upd, &old))
        );

        // Deleting + spec mutation: still rejected.
        let mut mut_spec = del_upd;
        mut_spec.spec.node_name = "node-2".to_owned();
        assert!(!validate_volume_attachment_update(&mut_spec, &old).is_empty());
    }
}
