//! `k8s.io/apimachinery/pkg/api/validation` (`ValidateObjectMeta*`,
//! annotations, owner references, finalizers, immutable fields) and
//! `pkg/apis/meta/v1/validation` (labels, label selectors).

use std::borrow::Cow;
use std::collections::BTreeMap;

use super::field::{BadValue, ErrorList, FieldError, FieldPath, json_quote};
use super::names::{
    TOTAL_ANNOTATION_SIZE_LIMIT, ValidateNameFn, is_dns1123_label, is_dns1123_subdomain,
    is_qualified_name, is_valid_label_value,
};
use crate::generated::meta_v1::{
    LabelSelector, LabelSelectorRequirement, ObjectMeta, OwnerReference,
};

/// `apimachineryvalidation.FieldImmutableErrorMsg`.
pub const FIELD_IMMUTABLE_ERROR_MSG: &str = "field is immutable";
/// `isNegativeErrorMsg`.
pub const IS_NEGATIVE_ERROR_MSG: &str = "must be greater than or equal to 0";
/// `isNotPositiveErrorMsg`.
pub const IS_NOT_POSITIVE_ERROR_MSG: &str = "must be greater than zero";

/// `metav1.FinalizerOrphanDependents`.
const FINALIZER_ORPHAN: &str = "orphan";
/// `metav1.FinalizerDeleteDependents`.
const FINALIZER_FOREGROUND: &str = "foregroundDeletion";
/// `core.FinalizerKubernetes`.
const FINALIZER_KUBERNETES: &str = "kubernetes";

/// `helper.standardFinalizers` (`pkg/apis/core/helper/helpers.go:341`): the
/// only finalizer names that may be used without a `<domain>/` prefix on
/// objects validated through `pkg/apis/core/validation`.
pub const STANDARD_FINALIZERS: [&str; 3] =
    [FINALIZER_KUBERNETES, FINALIZER_ORPHAN, FINALIZER_FOREGROUND];

/// `helper.IsStandardFinalizerName` (`pkg/apis/core/helper/helpers.go:348`).
#[must_use]
pub fn is_standard_finalizer_name(name: &str) -> bool {
    STANDARD_FINALIZERS.contains(&name)
}

/// `validateKubeFinalizerName` (`pkg/apis/core/validation/validation.go:8618`):
/// a name without any `/` must be one of [`STANDARD_FINALIZERS`]; the error
/// is reported at the finalizer's own (indexed) path.
#[must_use]
pub fn validate_kube_finalizer_name(name: &str, path: &FieldPath) -> ErrorList {
    if name.contains('/') || is_standard_finalizer_name(name) {
        ErrorList::new()
    } else {
        FieldError::invalid(
            path,
            name,
            "name is neither a standard finalizer name nor is it fully qualified",
        )
        .into()
    }
}

/// The `for i := range meta.Finalizers { validateKubeFinalizerName(...,
/// fldPath.Child("finalizers").Index(i)) }` loop that `pkg/apis/core/validation`
/// `ValidateObjectMeta` / `ValidateObjectMetaUpdate` append
/// (`validation.go:432-449`).
///
/// Paths are rendered only for a failing finalizer (same condition as
/// [`validate_kube_finalizer_name`]).
fn validate_kube_finalizer_names(finalizers: &[String], path: &FieldPath) -> ErrorList {
    let mut list = PathAt::child(path, "finalizers");
    let mut errs = ErrorList::new();
    for (i, f) in finalizers.iter().enumerate() {
        if f.contains('/') || is_standard_finalizer_name(f) {
            continue;
        }
        errs.append(validate_kube_finalizer_name(f, &list.get().index(i)));
    }
    errs
}

/// The path an error is reported at, rendered on first use: a valid object
/// (the common case on every write) never renders the child paths its
/// errors would have carried.
enum PathAt<'a> {
    /// A path the caller already rendered.
    Ready(&'a FieldPath),
    /// `parent.child(name)`, rendered (once) by the first [`PathAt::get`].
    Child(&'a FieldPath, &'static str, Option<FieldPath>),
}

impl<'a> PathAt<'a> {
    fn child(parent: &'a FieldPath, name: &'static str) -> Self {
        Self::Child(parent, name, None)
    }

    fn get(&mut self) -> &FieldPath {
        match self {
            Self::Ready(p) => p,
            Self::Child(parent, name, built) => {
                let (parent, name) = (*parent, *name);
                built.get_or_insert_with(|| parent.child(name))
            }
        }
    }
}

/// `list.Index(i)`, rendered (once, into `slot`) on first use.
fn item_at<'s>(slot: &'s mut Option<FieldPath>, list: &mut PathAt<'_>, i: usize) -> &'s FieldPath {
    slot.get_or_insert_with(|| list.get().index(i))
}

/// [`invalid_each`] at `path.child(child)`, rendering the child path only
/// when there is a message.
fn invalid_each_child(path: &FieldPath, child: &str, value: &str, msgs: Vec<String>) -> ErrorList {
    if msgs.is_empty() {
        return ErrorList::new();
    }
    invalid_each(&path.child(child), value, msgs)
}

/// One `field.Invalid(path, value, msg)` per message (the idiom every
/// upstream `for _, msg := range validation.IsXxx(v)` loop expands to).
///
/// The bad value is only converted (for a string: copied) when there is at
/// least one message, so the valid path allocates nothing.
pub fn invalid_each(path: &FieldPath, value: impl Into<BadValue>, msgs: Vec<String>) -> ErrorList {
    if msgs.is_empty() {
        return ErrorList::new();
    }
    let value = value.into();
    msgs.into_iter()
        .map(|m| FieldError::invalid(path, value.clone(), m))
        .collect()
}

/// `ValidateDNS1123Label(value, path)`.
#[must_use]
pub fn validate_dns1123_label(value: &str, path: &FieldPath) -> ErrorList {
    invalid_each(path, value, is_dns1123_label(value))
}

/// `ValidateDNS1123Subdomain(value, path)`.
#[must_use]
pub fn validate_dns1123_subdomain(value: &str, path: &FieldPath) -> ErrorList {
    invalid_each(path, value, is_dns1123_subdomain(value))
}

/// `ValidateQualifiedName(value, path)`.
#[must_use]
pub fn validate_qualified_name(value: &str, path: &FieldPath) -> ErrorList {
    invalid_each(path, value, is_qualified_name(value))
}

/// `ValidateNonnegativeField`.
#[must_use]
pub fn validate_nonnegative_field(value: i64, path: &FieldPath) -> ErrorList {
    if value < 0 {
        FieldError::invalid(path, value, IS_NEGATIVE_ERROR_MSG).into()
    } else {
        ErrorList::new()
    }
}

/// `ValidatePositiveField`.
#[must_use]
pub fn validate_positive_field(value: i64, path: &FieldPath) -> ErrorList {
    if value <= 0 {
        FieldError::invalid(path, value, IS_NOT_POSITIVE_ERROR_MSG).into()
    } else {
        ErrorList::new()
    }
}

/// `ValidateImmutableField(new, old, path)`: `Invalid(path, new, "field is
/// immutable")` (typed [`super::FieldErrorType::Immutable`]) when the values
/// differ; `value` renders the new value lazily.
pub fn validate_immutable_field<T: PartialEq + ?Sized>(
    new: &T,
    old: &T,
    path: &FieldPath,
    value: impl FnOnce() -> BadValue,
) -> ErrorList {
    if new == old {
        ErrorList::new()
    } else {
        FieldError::immutable(path, value()).into()
    }
}

/// Declarative `validate.Immutable`
/// (`apimachinery/pkg/api/validate/immutable.go`), which replaces
/// [`validate_immutable_field`] once a type's `+k8s:immutable` tag is beta or
/// stable: the same message, with `null` for the bad value.
#[must_use]
pub fn validate_declared_immutable<T: PartialEq + ?Sized>(
    new: &T,
    old: &T,
    path: &FieldPath,
) -> ErrorList {
    validate_immutable_field(new, old, path, || BadValue::Null)
}

/// `ValidateImmutableField` with upstream's comparison,
/// `apiequality.Semantic.DeepEqual` ([`crate::semantic::semantic_eq`]): a
/// value that differs from the stored one only in nil-versus-empty slices
/// or maps is unchanged.
pub fn validate_immutable_field_semantic<T>(
    new: &T,
    old: &T,
    path: &FieldPath,
    value: impl FnOnce() -> BadValue,
) -> ErrorList
where
    T: crate::schema::Value + Clone + PartialEq,
{
    if crate::semantic::semantic_eq(new, old) {
        ErrorList::new()
    } else {
        FieldError::immutable(path, value()).into()
    }
}

/// `ValidateLabelName` (`IsQualifiedName`).
#[must_use]
pub fn validate_label_name(name: &str, path: &FieldPath) -> ErrorList {
    validate_qualified_name(name, path)
}

/// `metav1validation.ValidateLabels`: every key is a qualified name and
/// every value a valid label value (errors are reported on `path` itself).
#[must_use]
pub fn validate_labels(labels: Option<&BTreeMap<String, String>>, path: &FieldPath) -> ErrorList {
    labels_at(labels, &mut PathAt::Ready(path))
}

/// [`validate_labels`] (each key through [`validate_label_name`]) at a
/// lazily rendered path.
fn labels_at(labels: Option<&BTreeMap<String, String>>, at: &mut PathAt<'_>) -> ErrorList {
    let mut errs = ErrorList::new();
    for (k, v) in labels.into_iter().flatten() {
        let msgs = is_qualified_name(k);
        if !msgs.is_empty() {
            errs.append(invalid_each(at.get(), k.as_str(), msgs));
        }
        let msgs = is_valid_label_value(v);
        if !msgs.is_empty() {
            errs.append(invalid_each(at.get(), v, msgs));
        }
    }
    errs
}

/// `ValidateAnnotations`: keys are case-insensitive qualified names and the
/// total size of keys and values is at most 256 KiB.
#[must_use]
pub fn validate_annotations(
    annotations: Option<&BTreeMap<String, String>>,
    path: &FieldPath,
) -> ErrorList {
    annotations_at(annotations, &mut PathAt::Ready(path))
}

/// `strings.ToLower(key)`, the form [`validate_annotations`] checks with
/// [`is_qualified_name`], borrowed when lowering cannot change that check.
///
/// For an ASCII key, [`is_qualified_name`] is case-sensitive only in the
/// DNS-1123 prefix before the first `/` (the name part accepts both cases,
/// ASCII lowering keeps every length, and three or more `/`-parts fail with
/// a fixed message), and none of its messages echo the key. So an ASCII key
/// whose prefix has no uppercase letter validates exactly like its lowered
/// form; every other key is lowered (Unicode-aware) as before.
fn annotation_key_lowered(key: &str) -> Cow<'_, str> {
    let prefix_has_upper = key
        .split_once('/')
        .is_some_and(|(prefix, _)| prefix.bytes().any(|b| b.is_ascii_uppercase()));
    if key.is_ascii() && !prefix_has_upper {
        Cow::Borrowed(key)
    } else {
        Cow::Owned(key.to_lowercase())
    }
}

/// [`validate_annotations`] at a lazily rendered path.
fn annotations_at(
    annotations: Option<&BTreeMap<String, String>>,
    at: &mut PathAt<'_>,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut total = 0_usize;
    for (k, v) in annotations.into_iter().flatten() {
        let msgs = is_qualified_name(&annotation_key_lowered(k));
        if !msgs.is_empty() {
            errs.append(invalid_each(at.get(), k, msgs));
        }
        total = total.saturating_add(k.len()).saturating_add(v.len());
    }
    if total > TOTAL_ANNOTATION_SIZE_LIMIT {
        errs.push(FieldError::too_long(at.get(), 256 * 1024));
    }
    errs
}

/// `json.Marshal(metav1.OwnerReference)` (field order and `omitempty` of
/// the external type).
fn owner_reference_json(r: &OwnerReference) -> String {
    let mut s = format!(
        "{{\"apiVersion\":{},\"kind\":{},\"name\":{},\"uid\":{}",
        json_quote(&r.api_version),
        json_quote(&r.kind),
        json_quote(&r.name),
        json_quote(&r.uid)
    );
    let bool_str = |b: bool| if b { "true" } else { "false" };
    if let Some(c) = r.controller {
        s.push_str(",\"controller\":");
        s.push_str(bool_str(c));
    }
    if let Some(b) = r.block_owner_deletion {
        s.push_str(",\"blockOwnerDeletion\":");
        s.push_str(bool_str(b));
    }
    s.push('}');
    s
}

/// One reference, reported at `list[i]` (rendered only on error).
fn validate_owner_reference(r: &OwnerReference, list: &mut PathAt<'_>, i: usize) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut slot = None;
    // `schema.ParseGroupVersion`: more than one `/` is a parse error.
    let parsed = match r.api_version.split_once('/') {
        None => Some(("", r.api_version.as_str())),
        Some((_, rest)) if rest.contains('/') => None,
        Some((g, v)) => Some((g, v)),
    };
    if r.api_version.is_empty() {
        errs.push(FieldError::required(
            &item_at(&mut slot, list, i).child("apiVersion"),
            "must not be empty",
        ));
    } else if parsed.is_none_or(|(_, v)| v.is_empty()) {
        errs.push(FieldError::invalid(
            &item_at(&mut slot, list, i).child("apiVersion"),
            &r.api_version,
            "must be <group>/<version> or <version>",
        ));
    }
    for (name, value) in [("kind", &r.kind), ("name", &r.name), ("uid", &r.uid)] {
        if value.is_empty() {
            errs.push(FieldError::required(
                &item_at(&mut slot, list, i).child(name),
                "must not be empty",
            ));
        }
    }
    // `BannedOwners`: core/v1 Event.
    if parsed == Some(("", "v1")) && r.kind == "Event" {
        errs.push(FieldError::invalid(
            item_at(&mut slot, list, i),
            BadValue::GoSyntax(owner_reference_json(r)),
            "/v1, Kind=Event is disallowed from being an owner",
        ));
    }
    errs
}

/// `ValidateOwnerReferences`: each reference is validated at its indexed
/// path (`metadata.ownerReferences[i].kind`), and at most one may be the
/// controller.
#[must_use]
pub fn validate_owner_references(refs: &[OwnerReference], path: &FieldPath) -> ErrorList {
    owner_references_at(refs, &mut PathAt::Ready(path))
}

/// [`validate_owner_references`] at a lazily rendered path; the first
/// controller's `kind/name` is formatted only for the conflict message.
fn owner_references_at(refs: &[OwnerReference], at: &mut PathAt<'_>) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut controller: Option<&OwnerReference> = None;
    for (i, r) in refs.iter().enumerate() {
        errs.append(validate_owner_reference(r, at, i));
        if r.controller == Some(true) {
            match controller {
                Some(prev) => {
                    let all: Vec<String> = refs.iter().map(owner_reference_json).collect();
                    errs.push(FieldError::invalid(
                        at.get(),
                        BadValue::GoSyntax(format!("[{}]", all.join(","))),
                        format!(
                            "Only one reference can have Controller set to true. Found \"true\" in references for {}/{} and {}/{}",
                            prev.kind, prev.name, r.kind, r.name
                        ),
                    ));
                }
                None => controller = Some(r),
            }
        }
    }
    errs
}

/// `ValidateFinalizers`: qualified names, and not both `orphan` and
/// `foregroundDeletion`.
#[must_use]
pub fn validate_finalizers(finalizers: &[String], path: &FieldPath) -> ErrorList {
    finalizers_at(finalizers, &mut PathAt::Ready(path))
}

/// [`validate_finalizers`] (each name through [`validate_qualified_name`])
/// at a lazily rendered path.
fn finalizers_at(finalizers: &[String], at: &mut PathAt<'_>) -> ErrorList {
    let mut errs = ErrorList::new();
    for f in finalizers {
        let msgs = is_qualified_name(f);
        if !msgs.is_empty() {
            errs.append(invalid_each(at.get(), f.as_str(), msgs));
        }
    }
    let has = |n: &str| finalizers.iter().any(|f| f == n);
    if has(FINALIZER_ORPHAN) && has(FINALIZER_FOREGROUND) {
        errs.push(FieldError::invalid(
            at.get(),
            BadValue::string_list(Some(finalizers)),
            format!("finalizer {FINALIZER_ORPHAN} and {FINALIZER_FOREGROUND} cannot be both set"),
        ));
    }
    errs
}

/// `pkg/apis/core/validation.ValidateObjectMeta(meta, requiresNamespace,
/// nameFn, path)` (`validation.go:432`): [`validate_generic_object_meta`]
/// plus [`validate_kube_finalizer_name`] for every `metadata.finalizers[i]`.
///
/// Every in-tree kind validated through `pkg/apis/core/validation` (core,
/// apps, batch, rbac, networking, policy, scheduling, discovery, events,
/// certificates, autoscaling, storage, ...) uses this flavour. Kinds whose
/// upstream validation calls the apimachinery `ValidateObjectMeta` directly
/// (coordination `Lease`, `RuntimeClass`, admissionregistration,
/// `CustomResourceDefinition`, `APIService`, custom resources) must call
/// [`validate_generic_object_meta`] instead.
#[must_use]
pub fn validate_object_meta(
    meta: &ObjectMeta,
    requires_namespace: bool,
    name_fn: ValidateNameFn,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = validate_generic_object_meta(meta, requires_namespace, name_fn, path);
    errs.append(validate_kube_finalizer_names(&meta.finalizers, path));
    errs
}

/// `k8s.io/apimachinery/pkg/api/validation.ValidateObjectMeta(meta,
/// requiresNamespace, nameFn, path)` (`objectmeta.go`): no standard-finalizer
/// rule (an unqualified `foo` finalizer is accepted).
///
/// Managed-fields validation is not ported (server-side apply owns it).
#[must_use]
pub fn validate_generic_object_meta(
    meta: &ObjectMeta,
    requires_namespace: bool,
    name_fn: ValidateNameFn,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if !meta.generate_name.is_empty() {
        errs.append(invalid_each_child(
            path,
            "generateName",
            &meta.generate_name,
            name_fn(&meta.generate_name, true),
        ));
    }
    if meta.name.is_empty() {
        errs.push(FieldError::required(
            &path.child("name"),
            "name or generateName is required",
        ));
    } else {
        errs.append(invalid_each_child(
            path,
            "name",
            &meta.name,
            name_fn(&meta.name, false),
        ));
    }
    if requires_namespace {
        if meta.namespace.is_empty() {
            errs.push(FieldError::required(&path.child("namespace"), ""));
        } else {
            errs.append(invalid_each_child(
                path,
                "namespace",
                &meta.namespace,
                is_dns1123_label(&meta.namespace),
            ));
        }
    } else if !meta.namespace.is_empty() {
        errs.push(FieldError::forbidden(
            &path.child("namespace"),
            "not allowed on this type",
        ));
    }
    if meta.generation < 0 {
        errs.append(validate_nonnegative_field(
            meta.generation,
            &path.child("generation"),
        ));
    }
    errs.append(labels_at(
        meta.labels.as_ref(),
        &mut PathAt::child(path, "labels"),
    ));
    errs.append(annotations_at(
        meta.annotations.as_ref(),
        &mut PathAt::child(path, "annotations"),
    ));
    errs.append(owner_references_at(
        &meta.owner_references,
        &mut PathAt::child(path, "ownerReferences"),
    ));
    errs.append(finalizers_at(
        &meta.finalizers,
        &mut PathAt::child(path, "finalizers"),
    ));
    errs
}

/// `pkg/apis/core/validation.ValidateObjectMetaUpdate(new, old, path)`
/// (`validation.go:442`): [`validate_generic_object_meta_update`] plus
/// [`validate_kube_finalizer_name`] for every **new** `finalizers[i]`.
///
/// Upstream does not ratchet this rule: a stored object that still carries
/// an unqualified non-standard finalizer can only be updated by a write that
/// drops it (deleting it, and removing the finalizer, stay possible).
#[must_use]
pub fn validate_object_meta_update(
    new: &ObjectMeta,
    old: &ObjectMeta,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = validate_generic_object_meta_update(new, old, path);
    errs.append(validate_kube_finalizer_names(&new.finalizers, path));
    errs
}

/// `k8s.io/apimachinery/pkg/api/validation.ValidateObjectMetaUpdate(new,
/// old, path)` (`objectmeta.go:337`).
#[must_use]
pub fn validate_generic_object_meta_update(
    new: &ObjectMeta,
    old: &ObjectMeta,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if old.deletion_timestamp.is_some() {
        let extra: std::collections::BTreeSet<&String> = new
            .finalizers
            .iter()
            .filter(|f| !old.finalizers.contains(f))
            .collect();
        if !extra.is_empty() {
            let extra: Vec<String> = extra.into_iter().cloned().collect();
            let list = super::field::go_string_slice(&extra);
            errs.push(FieldError::forbidden(
                &path.child("finalizers"),
                format!(
                    "no new finalizers can be added if the object is being deleted, found new finalizers {list}"
                ),
            ));
        }
    }
    if new.resource_version.is_empty() {
        errs.push(FieldError::invalid(
            &path.child("resourceVersion"),
            &new.resource_version,
            "must be specified for an update",
        ));
    }
    if new.generation < old.generation {
        errs.push(FieldError::invalid(
            &path.child("generation"),
            new.generation,
            "must not be decremented",
        ));
    }
    immutable_child(&mut errs, (&new.name, &old.name), path, "name", || {
        BadValue::from(&new.name)
    });
    immutable_child(
        &mut errs,
        (&new.namespace, &old.namespace),
        path,
        "namespace",
        || BadValue::from(&new.namespace),
    );
    immutable_child(&mut errs, (&new.uid, &old.uid), path, "uid", || {
        BadValue::from(&new.uid)
    });
    immutable_child(
        &mut errs,
        (&new.creation_timestamp, &old.creation_timestamp),
        path,
        "creationTimestamp",
        || BadValue::from(&new.creation_timestamp),
    );
    immutable_child(
        &mut errs,
        (&new.deletion_timestamp, &old.deletion_timestamp),
        path,
        "deletionTimestamp",
        || {
            new.deletion_timestamp
                .as_ref()
                .map_or(BadValue::Null, BadValue::from)
        },
    );
    immutable_child(
        &mut errs,
        (
            &new.deletion_grace_period_seconds,
            &old.deletion_grace_period_seconds,
        ),
        path,
        "deletionGracePeriodSeconds",
        || BadValue::opt_int(new.deletion_grace_period_seconds),
    );
    errs.append(labels_at(
        new.labels.as_ref(),
        &mut PathAt::child(path, "labels"),
    ));
    errs.append(annotations_at(
        new.annotations.as_ref(),
        &mut PathAt::child(path, "annotations"),
    ));
    errs.append(owner_references_at(
        &new.owner_references,
        &mut PathAt::child(path, "ownerReferences"),
    ));
    errs
}

/// [`validate_immutable_field`]`(new, old, path.child(child), value)`,
/// rendering the child path only when the values differ.
fn immutable_child<T: PartialEq + ?Sized>(
    errs: &mut ErrorList,
    (new, old): (&T, &T),
    path: &FieldPath,
    child: &str,
    value: impl FnOnce() -> BadValue,
) {
    if new == old {
        return;
    }
    errs.push(FieldError::immutable(&path.child(child), value()));
}

/// `metav1validation.LabelSelectorValidationOptions`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LabelSelectorValidationOptions {
    /// `AllowInvalidLabelValueInSelector`: values of `matchExpressions` are
    /// not checked (a stored selector written before the check existed stays
    /// updatable).
    pub allow_invalid_label_value_in_selector: bool,
}

/// `matchExpressions[i]`, reported at `list[i]` (paths rendered only on
/// error).
fn validate_label_selector_requirement(
    r: &LabelSelectorRequirement,
    opts: LabelSelectorValidationOptions,
    list: &mut PathAt<'_>,
    i: usize,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut slot = None;
    match r.operator.as_str() {
        "In" | "NotIn" => {
            if r.values.is_empty() {
                errs.push(FieldError::required(
                    &item_at(&mut slot, list, i).child("values"),
                    "must be specified when `operator` is 'In' or 'NotIn'",
                ));
            }
        }
        "Exists" | "DoesNotExist" => {
            if !r.values.is_empty() {
                errs.push(FieldError::forbidden(
                    &item_at(&mut slot, list, i).child("values"),
                    "may not be specified when `operator` is 'Exists' or 'DoesNotExist'",
                ));
            }
        }
        _ => errs.push(FieldError::invalid(
            &item_at(&mut slot, list, i).child("operator"),
            &r.operator,
            "not a valid selector operator",
        )),
    }
    let msgs = is_qualified_name(&r.key);
    if !msgs.is_empty() {
        errs.append(invalid_each(
            &item_at(&mut slot, list, i).child("key"),
            r.key.as_str(),
            msgs,
        ));
    }
    if !opts.allow_invalid_label_value_in_selector {
        let mut values: Option<FieldPath> = None;
        for (j, v) in r.values.iter().enumerate() {
            let msgs = is_valid_label_value(v);
            if msgs.is_empty() {
                continue;
            }
            let vp = values.get_or_insert_with(|| item_at(&mut slot, list, i).child("values"));
            errs.append(invalid_each(&vp.index(j), v, msgs));
        }
    }
    errs
}

/// `metav1validation.ValidateLabelSelector`
/// (`apimachinery/pkg/apis/meta/v1/validation/validation.go:64-74`) with
/// `AllowInvalidLabelValueInSelector: false` (`None` is valid).
#[must_use]
pub fn validate_label_selector(sel: Option<&LabelSelector>, path: &FieldPath) -> ErrorList {
    validate_label_selector_with_options(sel, LabelSelectorValidationOptions::default(), path)
}

/// `metav1validation.ValidateLabelSelector(sel, opts, path)` (`None` is
/// valid). Matches upstream: `allow_invalid_label_value_in_selector` relaxes
/// `matchExpressions` values only (`validation.go:71`); `matchLabels` are
/// always validated strictly (`validation.go:69`).
#[must_use]
pub fn validate_label_selector_with_options(
    sel: Option<&LabelSelector>,
    opts: LabelSelectorValidationOptions,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(sel) = sel else {
        return errs;
    };
    errs.append(labels_at(
        sel.match_labels.as_ref(),
        &mut PathAt::child(path, "matchLabels"),
    ));
    let mut list = PathAt::child(path, "matchExpressions");
    for (i, r) in sel.match_expressions.iter().enumerate() {
        errs.append(validate_label_selector_requirement(r, opts, &mut list, i));
    }
    errs
}

/// `metav1validation.LabelSelectorHasInvalidLabelValue`: some
/// `matchExpressions` value of `sel` is not a valid label value.
#[must_use]
pub fn label_selector_has_invalid_label_value(sel: Option<&LabelSelector>) -> bool {
    sel.is_some_and(|s| {
        s.match_expressions
            .iter()
            .flat_map(|r| r.values.iter())
            .any(|v| !is_valid_label_value(v).is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validation::{FieldErrorType, name_is_dns_subdomain};

    fn meta(name: &str, ns: &str) -> ObjectMeta {
        ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        }
    }

    #[test]
    fn owner_references_use_indexed_paths() {
        let ok = OwnerReference {
            api_version: "apps/v1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            name: "web".to_owned(),
            uid: "u1".to_owned(),
            controller: Some(true),
            block_owner_deletion: None,
        };
        let missing_kind = OwnerReference {
            kind: String::new(),
            controller: None,
            ..ok.clone()
        };
        let path = FieldPath::new("metadata").child("ownerReferences");
        let errs = validate_owner_references(&[ok.clone(), missing_kind], &path);
        assert!(
            errs.contains(FieldErrorType::Required, "metadata.ownerReferences[1].kind"),
            "{errs}"
        );
        assert_eq!(errs.len(), 1, "{errs}");
        let errs = validate_owner_references(&[ok.clone(), ok], &path);
        let body = errs
            .as_slice()
            .first()
            .map(FieldError::body)
            .unwrap_or_default();
        assert!(
            body.starts_with(r#"Invalid value: [{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"web","uid":"u1","controller":true},"#),
            "{body}"
        );
    }

    #[test]
    fn object_meta() {
        let p = FieldPath::new("metadata");
        assert!(
            validate_object_meta(&meta("a", "default"), true, name_is_dns_subdomain, &p).is_empty()
        );
        let e = validate_object_meta(&meta("", ""), true, name_is_dns_subdomain, &p);
        assert!(e.contains(FieldErrorType::Required, "metadata.name"));
        assert!(e.contains(FieldErrorType::Required, "metadata.namespace"));
        let e = validate_object_meta(&meta("a", "x"), false, name_is_dns_subdomain, &p);
        assert!(e.contains(FieldErrorType::Forbidden, "metadata.namespace"));
        let mut m = meta("a", "default");
        m.labels = Some(
            [("bad key!".to_owned(), "v".to_owned())]
                .into_iter()
                .collect(),
        );
        let e = validate_object_meta(&m, true, name_is_dns_subdomain, &p);
        assert!(e.contains(FieldErrorType::Invalid, "metadata.labels"));
    }

    #[test]
    fn object_meta_update() {
        let p = FieldPath::new("metadata");
        let mut old = meta("a", "default");
        old.resource_version = "1".to_owned();
        let mut new = old.clone();
        assert!(validate_object_meta_update(&new, &old, &p).is_empty());
        new.name = "b".to_owned();
        let e = validate_object_meta_update(&new, &old, &p);
        assert!(e.contains(FieldErrorType::Immutable, "metadata.name"));
        assert_eq!(
            e.iter().next().map(FieldError::body).as_deref(),
            Some(r#"Invalid value: "b": field is immutable"#)
        );
    }

    #[test]
    fn object_meta_update_renders_immutable_times_as_json() {
        let path = FieldPath::new("metadata");
        let mut old = meta("a", "default");
        old.resource_version = "1".into();
        let mut new = old.clone();
        new.creation_timestamp = crate::Time::from_unix(1, 123_456_789);
        new.deletion_timestamp = Some(crate::Time::from_unix(2, 0));
        let bodies = |a: &ObjectMeta, b: &ObjectMeta| {
            validate_object_meta_update(a, b, &path)
                .iter()
                .map(FieldError::body)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            bodies(&new, &old),
            [
                r#"Invalid value: "1970-01-01T00:00:01Z": field is immutable"#,
                r#"Invalid value: "1970-01-01T00:00:02Z": field is immutable"#,
            ]
        );
        assert_eq!(
            bodies(&old, &new),
            ["Invalid value: null: field is immutable"; 2]
        );
    }

    #[test]
    fn selectors() {
        let p = FieldPath::new("spec").child("selector");
        let sel = LabelSelector {
            match_labels: None,
            match_expressions: vec![LabelSelectorRequirement {
                key: "a".to_owned(),
                operator: "In".to_owned(),
                values: vec![],
            }],
        };
        let e = validate_label_selector(Some(&sel), &p);
        assert!(e.contains(
            FieldErrorType::Required,
            "spec.selector.matchExpressions[0].values"
        ));

        // P2-a: `allow_invalid_label_value` relaxes matchExpressions values
        // only, never matchLabels (`apimachinery/pkg/apis/meta/v1/validation/validation.go:69`).
        let mut ml = BTreeMap::new();
        ml.insert("app".to_owned(), "bad value!".to_owned());
        let sel_both = LabelSelector {
            match_labels: Some(ml),
            match_expressions: vec![LabelSelectorRequirement {
                key: "tier".to_owned(),
                operator: "In".to_owned(),
                values: vec!["bad expr!".to_owned()],
            }],
        };
        let relaxed = validate_label_selector_with_options(
            Some(&sel_both),
            LabelSelectorValidationOptions {
                allow_invalid_label_value_in_selector: true,
            },
            &p,
        );
        assert!(
            relaxed.contains(FieldErrorType::Invalid, "spec.selector.matchLabels"),
            "{relaxed}"
        );
        assert!(
            !relaxed.contains(
                FieldErrorType::Invalid,
                "spec.selector.matchExpressions[0].values[0]"
            ),
            "{relaxed}"
        );
    }

    fn fields(errs: &ErrorList) -> Vec<String> {
        errs.iter().map(|e| e.field.clone()).collect()
    }

    #[test]
    fn core_object_meta_requires_standard_or_qualified_finalizers() {
        let p = FieldPath::new("metadata");
        let mut m = meta("a", "default");
        m.finalizers = ["foo", "bad finalizer", "x.io/ok", "kubernetes", "orphan"]
            .map(str::to_owned)
            .to_vec();
        // `pkg/apis/core/validation.ValidateObjectMeta`: the apimachinery
        // error first, then one `validateKubeFinalizerName` per index.
        let errs = validate_object_meta(&m, true, name_is_dns_subdomain, &p);
        assert_eq!(
            fields(&errs),
            [
                "metadata.finalizers",
                "metadata.finalizers[0]",
                "metadata.finalizers[1]"
            ]
        );
        assert_eq!(
            errs.iter()
                .nth(1)
                .map(ToString::to_string)
                .unwrap_or_default(),
            r#"metadata.finalizers[0]: Invalid value: "foo": name is neither a standard finalizer name nor is it fully qualified"#
        );
        // The apimachinery flavour only checks qualified-name syntax.
        let generic = validate_generic_object_meta(&m, true, name_is_dns_subdomain, &p);
        assert_eq!(fields(&generic), ["metadata.finalizers"]);
        // Every standard name and any `domain/name` passes.
        m.finalizers = STANDARD_FINALIZERS
            .iter()
            .filter(|f| **f != "orphan")
            .map(|f| (*f).to_owned())
            .chain(["example.com/x".to_owned()])
            .collect();
        assert!(validate_object_meta(&m, true, name_is_dns_subdomain, &p).is_empty());
        assert!(is_standard_finalizer_name("orphan"));
        assert!(!is_standard_finalizer_name("foo"));
    }

    #[test]
    fn core_object_meta_update_checks_new_finalizers_without_ratcheting() {
        let p = FieldPath::new("metadata");
        let mut old = meta("a", "default");
        old.resource_version = "1".to_owned();
        old.finalizers = vec!["foo".to_owned()];
        let mut new = old.clone();
        // `ValidateObjectMetaUpdate` re-checks the new list even when the
        // stored object already carried the name.
        assert_eq!(
            fields(&validate_object_meta_update(&new, &old, &p)),
            ["metadata.finalizers[0]"]
        );
        assert!(validate_generic_object_meta_update(&new, &old, &p).is_empty());
        // Dropping it is the way out.
        new.finalizers.clear();
        assert!(validate_object_meta_update(&new, &old, &p).is_empty());
    }

    #[test]
    fn dedup_by_message_keeps_first_occurrences() {
        let p = FieldPath::new("metadata").child("finalizers").index(0);
        let mut errs = validate_kube_finalizer_name("foo", &p);
        errs.append(validate_kube_finalizer_name("bar", &p));
        errs.append(validate_kube_finalizer_name("foo", &p));
        errs.append(validate_kube_finalizer_name("foo", &FieldPath::new("x")));
        let d = errs.dedup_by_message();
        assert_eq!(d.len(), 3);
        assert_eq!(
            fields(&d),
            ["metadata.finalizers[0]", "metadata.finalizers[0]", "x"]
        );
        assert!(
            d.iter()
                .nth(1)
                .is_some_and(|e| e.to_string().contains(r#""bar""#))
        );
    }

    /// Every string of at most `max_len` chars over `alphabet`.
    fn all_strings(alphabet: &[char], max_len: usize) -> Vec<String> {
        let mut out = vec![String::new()];
        let mut frontier = vec![String::new()];
        for _ in 0..max_len {
            let mut next = Vec::new();
            for s in &frontier {
                for &c in alphabet {
                    let mut t = s.clone();
                    t.push(c);
                    next.push(t);
                }
            }
            out.extend_from_slice(&next);
            frontier = next;
        }
        out
    }

    /// The borrowed ASCII fast path of `annotation_key_lowered` validates
    /// exactly like the old `is_qualified_name(&k.to_lowercase())`.
    #[test]
    fn annotation_key_fast_path_matches_unicode_lowering() {
        let p = FieldPath::new("metadata").child("annotations");
        let mut keys = all_strings(&['a', 'Z', '/', '.', '-', '_', '9', 'é', 'İ', ' '], 4);
        keys.push(format!("{}/{}", "A".repeat(250), "b".repeat(64)));
        keys.push(format!("Example.COM/{}", "K".repeat(63)));
        keys.push(format!("example.com/{}", "K".repeat(64)));
        for k in keys {
            let want = invalid_each(&p, k.as_str(), is_qualified_name(&k.to_lowercase()));
            let annotations = BTreeMap::from([(k.clone(), String::new())]);
            assert_eq!(validate_annotations(Some(&annotations), &p), want, "{k:?}");
        }
    }

    /// The stack-buffer `generateName` mask checks exactly the string the
    /// heap mask builds: upstream `maskTrailingDash`, `name[:len-2] + "a"`
    /// over bytes, with each byte of a cut UTF-8 sequence read as `_`.
    #[test]
    fn masked_generate_name_matches_heap_mask() {
        use crate::validation::{is_dns1035_label, name_is_dns_label, name_is_dns1035_label};
        let old_mask = |name: &str| {
            let b = name.as_bytes();
            if b.len() <= 1 || !name.ends_with('-') {
                return name.to_owned();
            }
            let head = b.get(..b.len() - 2).unwrap_or_default();
            let valid = match std::str::from_utf8(head) {
                Ok(h) => h,
                Err(e) => std::str::from_utf8(head.get(..e.valid_up_to()).unwrap_or_default())
                    .unwrap_or_default(),
            };
            let mut m = valid.to_owned();
            m.extend(std::iter::repeat_n('_', head.len() - valid.len()));
            m.push('a');
            m
        };
        let mut names = all_strings(&['a', 'Z', '-', '.', '_', '9', 'é'], 4);
        for n in [62, 63, 64, 252, 253, 254, 255, 256, 257, 300] {
            names.push(format!("{}-", "a".repeat(n)));
            names.push(format!("{}é-", "a".repeat(n - 2)));
        }
        for name in names {
            let m = old_mask(&name);
            assert_eq!(
                name_is_dns_subdomain(&name, true),
                is_dns1123_subdomain(&m),
                "{name:?}"
            );
            assert_eq!(
                name_is_dns_label(&name, true),
                is_dns1123_label(&m),
                "{name:?}"
            );
            assert_eq!(
                name_is_dns1035_label(&name, true),
                is_dns1035_label(&m),
                "{name:?}"
            );
        }
    }
}
