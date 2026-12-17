//! Field ownership (`metadata.managedFields`) and the server-side apply /
//! update algorithms of `k8s.io/apimachinery/pkg/util/managedfields` +
//! `sigs.k8s.io/structured-merge-diff/v6/merge.Updater`, composed exactly
//! like `NewDefaultFieldManager`:
//!
//! `VersionCheck → LastAppliedUpdater → LastAppliedManager →
//! SkipNonApplied → CapManagers(10) → BuildManagerInfo →
//! ManagedFieldsUpdater → StripMeta → StructuredMerge`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use rk_api_meta::meta_v1::StatusDetails;
use rk_api_meta::{FieldsV1, ManagedFieldsEntry, Status, StatusCause, Time};

use super::fieldset::{FieldSet, Path, PathElement, PathMatcherStep};
use super::schema::{Ty, root};
use super::value::{Value, equals};
use super::walk::{Comparison, ToSet, compare, ensure_named, merge, remove_items, to_field_set};
use crate::registry::{MessageDescriptor, Registry};

/// `metav1.ManagedFieldsOperationApply`.
pub const OPERATION_APPLY: &str = "Apply";
/// `metav1.ManagedFieldsOperationUpdate`.
pub const OPERATION_UPDATE: &str = "Update";
/// `metav1.CauseTypeFieldManagerConflict`.
pub const CAUSE_FIELD_MANAGER_CONFLICT: &str = "FieldManagerConflict";
/// `validation.FieldManagerMaxLength`.
pub const FIELD_MANAGER_MAX_LENGTH: usize = 128;
/// `DefaultMaxUpdateManagers`.
pub const MAX_UPDATE_MANAGERS: usize = 10;
/// The bucket the oldest update managers are merged into.
pub const ANCIENT_CHANGES: &str = "ancient-changes";
/// The `Update` manager that takes ownership of every populated field of an
/// object without managed fields on its first apply (`skipNonApplied`).
pub const BEFORE_FIRST_APPLY: &str = "before-first-apply";
/// `corev1.LastAppliedConfigAnnotation`: the client-side apply annotation
/// bridged during CSA -> SSA migration by `LastAppliedManager` /
/// `LastAppliedUpdater`.
pub const LAST_APPLIED_CONFIG_ANNOTATION: &str = "kubectl.kubernetes.io/last-applied-configuration";
/// Default field manager of `kubectl apply --server-side` for which
/// `LastAppliedManager` and `LastAppliedUpdater` bridge CSA -> SSA migration.
pub const KUBECTL_FIELD_MANAGER: &str = "kubectl";

/// Server-side apply / field-tracking failure: an 8-byte pointer to the
/// exact upstream `metav1.Status`.
#[derive(Clone, Debug)]
pub struct SsaError(Box<Status>);

const _: () = assert!(core::mem::size_of::<SsaError>() <= 24);

impl SsaError {
    /// HTTP status code.
    #[must_use]
    pub fn code(&self) -> u16 {
        u16::try_from(self.0.code).unwrap_or(500)
    }

    /// The `metav1.Status` body.
    #[must_use]
    pub fn status(&self) -> &Status {
        &self.0
    }

    /// Takes the `metav1.Status` body.
    #[must_use]
    pub fn into_status(self) -> Status {
        *self.0
    }
}

impl core::fmt::Display for SsaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({}): {}", self.0.code, self.0.reason, self.0.message)
    }
}

impl std::error::Error for SsaError {}

#[cold]
#[inline(never)]
fn bad_request(msg: impl Into<String>) -> SsaError {
    SsaError(Box::new(Status::bad_request(&msg.into())))
}

/// A plain Go `error` surfaced through `ErrorToAPIStatus` (500, no reason).
#[cold]
#[inline(never)]
fn internal(msg: impl Into<String>) -> SsaError {
    SsaError(Box::new(Status::failure(500, "", msg)))
}

/// Which fields an operation may own (`ResetFieldsStrategy`): the main
/// resource never owns `status` of a kind with a status subresource; the
/// `status` subresource owns what its strategy lets it write (`status`
/// only, or everything but the reset paths, e.g. `spec` of a Service).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FieldScope {
    /// Every field.
    #[default]
    All,
    /// Every top-level field except these.
    Exclude(&'static [&'static str]),
    /// Only these top-level fields.
    Only(&'static [&'static str]),
    /// Everything except these field paths and their descendants
    /// (`GetResetFields`, e.g. `[["spec"], ["metadata", "labels"]]`).
    Reset(&'static [&'static [&'static str]]),
    /// Only paths matching one of these prefix matchers and their descendants
    /// (`GetResetFieldsFilter` with `fieldpath.NewIncludeMatcherFilter`).
    Include(&'static [&'static [PathMatcherStep]]),
}

impl FieldScope {
    fn keeps(self, pe: &PathElement) -> bool {
        let name = match pe {
            PathElement::Field(n) => n.as_str(),
            _ => return !matches!(self, Self::Only(_) | Self::Include(_)),
        };
        match self {
            Self::All | Self::Reset(_) | Self::Include(_) => true,
            Self::Exclude(x) => !x.contains(&name),
            Self::Only(x) => x.contains(&name),
        }
    }

    fn filter(self, s: &FieldSet) -> FieldSet {
        match self {
            Self::All => s.clone(),
            Self::Reset(paths) => {
                let mut out = s.clone();
                out.remove_reset_paths(paths);
                out
            }
            Self::Include(prefixes) => s.filter_include(prefixes),
            _ => s.filter_top(|pe| self.keeps(pe)),
        }
    }

    fn filter_in_place(self, s: &mut FieldSet) {
        match self {
            Self::All => {}
            Self::Reset(paths) => s.remove_reset_paths(paths),
            Self::Include(prefixes) => *s = s.filter_include(prefixes),
            Self::Exclude(_) | Self::Only(_) => s.retain_top(|pe| self.keeps(pe)),
        }
    }
}

/// Default manager name when `fieldManager` and `User-Agent` both yield an
/// empty prefix (upstream
/// `staging/src/k8s.io/apimachinery/pkg/util/managedfields/internal/buildmanagerinfo.go:63-74`).
const UNKNOWN_MANAGER: &str = "unknown";

/// Normalizes a request's manager name the same way upstream
/// `buildManagerInfoManager.buildManagerInfo` does (`""` → `"unknown"`).
#[inline]
const fn effective_manager(manager: &str) -> &str {
    if manager.is_empty() {
        UNKNOWN_MANAGER
    } else {
        manager
    }
}

/// `BuildManagerIdentifier` fields (the time and field set excluded; the
/// `apiVersion` only for `Update` operations).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ManagerId {
    /// The identifier JSON, which is also the upstream sort key.
    json: String,
    manager: String,
    operation: String,
    api_version: String,
    subresource: String,
}

impl ManagerId {
    fn new(manager: &str, operation: &str, api_version: &str, subresource: &str) -> Self {
        let api_version = if operation == OPERATION_APPLY {
            ""
        } else {
            api_version
        };
        let mut j = Vec::with_capacity(64);
        j.push(b'{');
        let mut first = true;
        for (k, v) in [
            ("manager", manager),
            ("operation", operation),
            ("apiVersion", api_version),
            ("subresource", subresource),
        ] {
            if v.is_empty() {
                continue;
            }
            if !core::mem::replace(&mut first, false) {
                j.push(b',');
            }
            rk_api_meta::write_json_string(k, &mut j);
            j.push(b':');
            rk_api_meta::write_json_string(v, &mut j);
        }
        j.push(b'}');
        Self {
            json: String::from_utf8_lossy(&j).into_owned(),
            manager: manager.to_owned(),
            operation: operation.to_owned(),
            api_version: api_version.to_owned(),
            subresource: subresource.to_owned(),
        }
    }

    fn applied(&self) -> bool {
        self.operation == OPERATION_APPLY
    }

    /// `printManager`.
    fn display(&self) -> String {
        let mut s = crate::gofmt::go_quote(&self.manager);
        if !self.subresource.is_empty() {
            s.push_str(" with subresource ");
            s.push_str(&crate::gofmt::go_quote(&self.subresource));
        }
        if self.operation == OPERATION_UPDATE {
            s.push_str(" using ");
            s.push_str(&self.api_version);
        }
        s
    }
}

/// One manager's versioned set and time.
#[derive(Clone, Debug)]
struct Owned {
    set: FieldSet,
    api_version: String,
    time: Option<Time>,
}

type Managed = BTreeMap<ManagerId, Owned>;

/// `DecodeManagedFields`.
fn decode(entries: &[ManagedFieldsEntry]) -> Result<Managed, String> {
    let mut out = Managed::new();
    for (i, e) in entries.iter().enumerate() {
        if e.operation != OPERATION_APPLY && e.operation != OPERATION_UPDATE {
            return Err("operation must be `Apply` or `Update`".to_owned());
        }
        if e.api_version.is_empty() {
            return Err("apiVersion must not be empty".to_owned());
        }
        match e.fields_type.as_str() {
            "FieldsV1" => {}
            "" => return Err(format!("missing fieldsType in managed fields entry {i}")),
            other => {
                return Err(format!(
                    "invalid fieldsType {} in managed fields entry {i}",
                    crate::gofmt::go_quote(other)
                ));
            }
        }
        let set = match e.fields_v1.as_ref().filter(|f| !f.is_zero()) {
            Some(f) => FieldSet::from_fields_v1(f.raw())
                .map_err(|err| format!("error decoding versioned set: {err}"))?,
            None => FieldSet::new(),
        };
        let id = ManagerId::new(&e.manager, &e.operation, &e.api_version, &e.subresource);
        out.insert(
            id,
            Owned {
                set,
                api_version: e.api_version.clone(),
                time: e.time,
            },
        );
    }
    Ok(out)
}

/// `encodeManagedFields` + `sortEncodedManagedFields`.
fn encode(managed: &Managed) -> Vec<ManagedFieldsEntry> {
    let mut out: Vec<ManagedFieldsEntry> = managed
        .iter()
        .map(|(id, o)| ManagedFieldsEntry {
            manager: id.manager.clone(),
            operation: id.operation.clone(),
            api_version: o.api_version.clone(),
            time: o.time,
            fields_type: "FieldsV1".to_owned(),
            fields_v1: Some(FieldsV1::new(o.set.to_fields_v1())),
            subresource: id.subresource.clone(),
        })
        .collect();
    out.sort_by(|p, q| {
        let secs = |t: Option<Time>| t.map_or(0, |t| t.unix_seconds());
        p.operation
            .cmp(&q.operation)
            .then_with(|| secs(p.time).cmp(&secs(q.time)))
            .then_with(|| p.manager.cmp(&q.manager))
            .then_with(|| p.api_version.cmp(&q.api_version))
            .then_with(|| p.subresource.cmp(&q.subresource))
    });
    out
}

/// `true` for the `[{}]` reset marker (`isResetManagedFields`). An explicit
/// `managedFields: []` resets too, but is indistinguishable from an omitted
/// list once decoded: the request decoder detects it in the raw body
/// ([`explicit_empty_managed_fields`]) and substitutes this marker.
#[must_use]
pub fn is_reset(entries: &[ManagedFieldsEntry]) -> bool {
    matches!(entries, [only] if *only == ManagedFieldsEntry::default())
}

/// The `[{}]` reset marker [`is_reset`] recognizes.
#[must_use]
pub fn reset_marker() -> Vec<ManagedFieldsEntry> {
    vec![ManagedFieldsEntry::default()]
}

/// `true` when a JSON object body carries an explicit, empty
/// `metadata.managedFields: []` (a Go non-nil empty slice: a reset), as
/// opposed to an omitted or `null` list. Keys are compared after JSON
/// unescaping, so every valid spelling counts (`"managed\u0046ields"` is
/// `managedFields`). Cheap for the common case: the body is only parsed
/// when it mentions `managedFields` literally or contains a `\u` escape.
#[must_use]
pub fn explicit_empty_managed_fields(json: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"managedFields";
    // Any other JSON spelling of a key letter is a `\uXXXX` escape.
    const ESCAPE: &[u8] = b"\\u";
    let mentions = |n: &[u8]| json.windows(n.len()).any(|w| w == n);
    if !mentions(NEEDLE) && !mentions(ESCAPE) {
        return false;
    }
    let limits = rk_dyndoc::ParseLimits {
        max_bytes: json.len(),
        max_depth: 512,
        max_nodes: usize::MAX,
    };
    let Ok(doc) = rk_dyndoc::DynDoc::parse_with_limits(json, limits) else {
        return false;
    };
    fn field<'d>(v: rk_dyndoc::ValueRef<'d>, k: &str) -> Option<rk_dyndoc::ValueRef<'d>> {
        v.object_entries()
            .filter(|(name, _)| *name == k)
            .last()
            .map(|(_, x)| x)
    }
    let root = doc.root_ref();
    if root.kind() != rk_dyndoc::ValueKind::Object {
        return false;
    }
    field(root, "metadata")
        .filter(|m| m.kind() == rk_dyndoc::ValueKind::Object)
        .and_then(|m| field(m, "managedFields"))
        .is_some_and(|mf| {
            mf.kind() == rk_dyndoc::ValueKind::Array && mf.array_iter().next().is_none()
        })
}

/// Cached `StripMetaManager` field set: server-owned metadata is never tracked.
fn strip_meta_set() -> &'static FieldSet {
    static STRIP_META: OnceLock<FieldSet> = OnceLock::new();
    STRIP_META.get_or_init(|| {
        let mut strip = FieldSet::new();
        let f = PathElement::field;
        strip.insert(&[f("apiVersion")]);
        strip.insert(&[f("kind")]);
        strip.insert(&[f("metadata")]);
        for n in [
            "name",
            "namespace",
            "creationTimestamp",
            "selfLink",
            "uid",
            "clusterName",
            "generation",
            "managedFields",
            "resourceVersion",
        ] {
            strip.insert(&[f("metadata"), f(n)]);
        }
        strip
    })
}

/// `StripMetaManager`: removes server-owned metadata from `set` in place.
fn strip_meta_in_place(set: &mut FieldSet) {
    set.remove_set(strip_meta_set());
}

/// Removes `metadata.managedFields` from an object value.
pub fn strip_managed_fields(v: &mut Value) {
    if let Some(m) = v.as_map_mut().and_then(|m| m.get_mut("metadata")) {
        if let Some(meta) = m.as_map_mut() {
            meta.remove("managedFields");
        }
    }
}

/// `v` cloned with [`strip_managed_fields`] applied, without deep-copying
/// the dropped list first (the tracked values carry the whole
/// `managedFields` tree, often larger than the spec).
fn clone_without_managed_fields(v: &Value) -> Value {
    let Some(root) = v.as_map() else {
        return v.clone();
    };
    let Some(Value::Map(meta)) = root.get("metadata") else {
        return v.clone();
    };
    if !meta.contains_key("managedFields") {
        return v.clone();
    }
    Value::Map(
        root.iter()
            .map(|(k, x)| {
                let x = if k.as_str() == "metadata" {
                    Value::Map(
                        meta.iter()
                            .filter(|(mk, _)| mk.as_str() != "managedFields")
                            .map(|(mk, mv)| (mk.clone(), mv.clone()))
                            .collect(),
                    )
                } else {
                    x.clone()
                };
                (k.clone(), x)
            })
            .collect(),
    )
}

/// `.metadata.managedFields`.
fn managed_fields_path() -> [PathElement; 2] {
    [
        PathElement::field("metadata"),
        PathElement::field("managedFields"),
    ]
}

/// `true` for an object whose `metadata` is an object or absent.
///
/// For two such values, [`compare`] of the values as they are followed by
/// dropping `.metadata.managedFields` and everything below it from the
/// added / modified / removed sets is exactly [`compare`] of their
/// [`strip_managed_fields`] copies: stripping removes only that one member
/// of a `metadata` map (never `metadata` itself, so the root keys, the
/// `metadata` presence on each side and its post-item hook are unchanged);
/// every other member is compared identically; and when stripping empties
/// `metadata` on both sides, the stripped leaf comparison of two empty
/// maps (or of a map against an absent `metadata`) reports exactly what
/// the unstripped walk reports outside the dropped subtree. The guard
/// excludes the one shape where that fails (a non-map `metadata` against
/// a map one), which falls back to stripping clones.
fn strippable_in_place(v: &Value) -> bool {
    v.as_map()
        .is_some_and(|m| matches!(m.get("metadata"), None | Some(Value::Map(_))))
}

/// [`compare`] of `live` and `new` with `metadata.managedFields` stripped
/// from both, without cloning either object when both are
/// [`strippable_in_place`].
pub(super) fn compare_without_managed_fields(
    t: &Target<'_>,
    live: &Value,
    new: &Value,
) -> Comparison {
    let (reg, ty) = (t.reg(), t.ty());
    if strippable_in_place(live) && strippable_in_place(new) {
        let mut cmp = compare(reg, ty, live, new);
        let mf = managed_fields_path();
        cmp.added.remove_prefix(&mf);
        cmp.modified.remove_prefix(&mf);
        cmp.removed.remove_prefix(&mf);
        return cmp;
    }
    let live = clone_without_managed_fields(live);
    let new = clone_without_managed_fields(new);
    compare(reg, ty, &live, &new)
}

/// One field-manager conflict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    /// `printManager` of the conflicting manager.
    pub manager: String,
    /// The conflicting field path (`.spec.replicas`).
    pub path: String,
}

/// `NewConflictError` (409 `Conflict` with `FieldManagerConflict` causes).
fn conflict_error(conflicts: &[(ManagerId, Path)]) -> SsaError {
    let causes = conflicts
        .iter()
        .map(|(m, p)| StatusCause {
            reason: CAUSE_FIELD_MANAGER_CONFLICT.to_owned(),
            message: format!("conflict with {}", m.display()),
            field: p.to_string(),
        })
        .collect();
    let message = match conflicts {
        [(m, p)] => format!(
            "Apply failed with 1 conflict: conflict with {}: {p}",
            m.display()
        ),
        _ => {
            let mut lines: Vec<String> = Vec::new();
            let mut last: Option<&ManagerId> = None;
            for (m, p) in conflicts {
                if last != Some(m) {
                    lines.push(format!("conflicts with {}:", m.display()));
                    last = Some(m);
                }
                lines.push(format!("- {p}"));
            }
            format!(
                "Apply failed with {} conflicts: {}",
                conflicts.len(),
                lines.join("\n")
            )
        }
    };
    let mut s = Status::failure(409, rk_api_meta::status::reason::CONFLICT, message);
    s.details = Some(Box::new(StatusDetails {
        causes,
        ..StatusDetails::default()
    }));
    SsaError(Box::new(s))
}

/// Static context of one operation.
#[derive(Clone, Copy, Debug)]
pub struct Target<'a> {
    /// Root type of the object.
    pub descriptor: MessageDescriptor,
    /// `apiVersion` of the served object (`v1`, `apps/v1`).
    pub api_version: &'a str,
    /// `kind` of the served object.
    pub kind: &'a str,
    /// Field manager.
    pub manager: &'a str,
    /// Subresource (`""`, `status`, `scale`, ...).
    pub subresource: &'a str,
    /// Fields the operation may own.
    pub scope: FieldScope,
    /// `time` of a changed entry.
    pub now: Time,
    /// The empty object of the kind (its typed zero value as unstructured):
    /// the base `before-first-apply` ownership is computed from. `None` =
    /// `{}`.
    pub empty: Option<&'a Value>,
    /// A custom resource registry ([`Registry::with_dynamic`]): when set,
    /// the object is typed by its CRD structural schema instead of
    /// `descriptor`.
    pub registry: Option<&'a Registry>,
}

impl Target<'_> {
    fn reg(&self) -> &Registry {
        self.registry.unwrap_or_else(|| self.descriptor.registry())
    }

    fn ty(&self) -> Ty {
        if self.registry.is_some_and(|r| r.dynamic().is_some()) {
            return Ty::Dyn(0);
        }
        root(self.reg(), self.descriptor.msg())
    }
}

/// The API group of an `apiVersion` (`""` for the core group).
fn api_group(api_version: &str) -> &str {
    api_version.split_once('/').map_or("", |(g, _)| g)
}

/// Drops the managers whose entries are versioned in another API group than
/// the request: upstream's field manager only converts between versions of
/// its own group, so `versionConverter.Convert` fails with
/// `IsMissingVersionError` and the manager is deleted
/// (`sigs.k8s.io/structured-merge-diff/v6/merge/update.go:96-116` in
/// `update`, `:192-197` in `reconcileManagedFieldsWithSchemaChanges`;
/// `staging/src/k8s.io/apimachinery/pkg/util/managedfields/internal/versionconverter.go`).
/// Only the cohabiting `Event` groups (`v1` / `events.k8s.io/v1`) reach
/// this in practice.
fn drop_other_group_managers(t: &Target<'_>, managed: &mut Managed) {
    let group = api_group(t.api_version);
    managed.retain(|_, o| api_group(&o.api_version) == group);
}

/// `merge.Updater.update`: strips the fields `new` changed relative to
/// `live` from every other manager (conflicts when `force` is off) and the
/// removed fields from everyone.
fn update_owners(
    t: &Target<'_>,
    live: &Value,
    new: &Value,
    managed: &mut Managed,
    me: &ManagerId,
    force: bool,
) -> Result<Comparison, Vec<(ManagerId, Path)>> {
    let cmp = compare(t.reg(), t.ty(), live, new);
    update_owners_from(t, cmp, managed, me, force)
}

/// [`update_owners`] given the comparison of `live` and `new` (which does
/// not depend on `managed`).
fn update_owners_from(
    t: &Target<'_>,
    mut cmp: Comparison,
    managed: &mut Managed,
    me: &ManagerId,
    force: bool,
) -> Result<Comparison, Vec<(ManagerId, Path)>> {
    drop_other_group_managers(t, managed);
    t.scope.filter_in_place(&mut cmp.added);
    t.scope.filter_in_place(&mut cmp.modified);
    t.scope.filter_in_place(&mut cmp.removed);
    let changed = cmp.changed();
    let mut conflicts: Vec<(ManagerId, FieldSet)> = Vec::new();
    for (id, owned) in managed.iter() {
        if id == me {
            continue;
        }
        let c = owned.set.intersection(&changed);
        if !c.is_empty() {
            conflicts.push((id.clone(), c));
        }
    }
    if !force && !conflicts.is_empty() {
        let flat: Vec<(ManagerId, Path)> = conflicts
            .iter()
            .flat_map(|(id, s)| s.paths().into_iter().map(move |p| (id.clone(), p)))
            .collect();
        return Err(flat);
    }
    for (id, c) in &conflicts {
        if let Some(o) = managed.get_mut(id) {
            o.set.remove_set(c);
        }
    }
    if !cmp.removed.is_empty() {
        for (id, o) in managed.iter_mut() {
            if id != me {
                o.set.remove_set(&cmp.removed);
            }
        }
    }
    managed.retain(|_, o| !o.set.is_empty());
    Ok(cmp)
}

/// `merge.Updater.prune`: removes what the applier owned last time, no
/// longer applies, and nobody else owns.
fn prune(t: &Target<'_>, merged: Value, managed: &Managed, last: &FieldSet) -> Value {
    if last.is_empty() {
        return merged;
    }
    let (reg, ty) = (t.reg(), t.ty());
    let mset = ensure_named(reg, ty, &to_field_set(reg, ty, &merged));
    let last = ensure_named(reg, ty, last);
    let pruned1 = remove_items(reg, ty, &merged, &last);
    let p1set = ensure_named(reg, ty, &to_field_set(reg, ty, &pruned1));
    let owned = managed
        .values()
        .fold(FieldSet::new(), |acc, o| acc.union(&o.set));
    let owned = ensure_named(reg, ty, &owned);
    let unowned = mset.difference(&p1set.union(&owned));
    if unowned.is_empty() {
        // `remove_items` of an empty set copies `merged` unchanged, so the
        // second pass would yield `p2set == mset` and a final removal set
        // `(mset − mset) ∩ last` that is empty: the result is `merged`,
        // without the two deep copies and the third `ToFieldSet` walk.
        return merged;
    }
    let pruned2 = remove_items(reg, ty, &merged, &unowned);
    let p2set = ensure_named(reg, ty, &to_field_set(reg, ty, &pruned2));
    let pruned = mset.difference(&p2set).intersection(&last);
    if pruned.is_empty() {
        // Nothing this manager owned is left unowned: `merged` as is, not
        // an identical deep copy.
        return merged;
    }
    remove_items(reg, ty, &merged, &pruned)
}

/// `capManagersManager.capUpdateManagers`.
fn cap_update_managers(managed: &mut Managed) {
    let mut updaters: Vec<(ManagerId, Option<Time>)> = managed
        .iter()
        .filter(|(id, _)| !id.applied())
        .map(|(id, o)| (id.clone(), o.time))
        .collect();
    if updaters.len() <= MAX_UPDATE_MANAGERS {
        return;
    }
    updaters.sort_by(|(a, ta), (b, tb)| {
        let secs = |t: &Option<Time>| t.map_or(0, |t| t.unix_seconds());
        secs(ta).cmp(&secs(tb)).then_with(|| a.json.cmp(&b.json))
    });
    let mut first_by_version: BTreeMap<String, ManagerId> = BTreeMap::new();
    let mut len = updaters.len();
    for (id, time) in updaters {
        if len <= MAX_UPDATE_MANAGERS {
            break;
        }
        let Some(owned) = managed.get(&id).cloned() else {
            continue;
        };
        let version = owned.api_version.clone();
        let bucket = ManagerId::new(ANCIENT_CHANGES, OPERATION_UPDATE, &version, "");
        match first_by_version.get(&version) {
            // An existing bucket sorted among the oldest entries is the merge
            // target, never a source: folding it into itself and then
            // deleting `id` would drop the freshly merged bucket.
            Some(_) if id == bucket => {}
            Some(first) => {
                if !managed.contains_key(&bucket) {
                    if let Some(s) = managed.remove(first) {
                        managed.insert(bucket.clone(), s);
                    }
                }
                let prev = managed
                    .get(&bucket)
                    .map(|o| o.set.clone())
                    .unwrap_or_default();
                managed.insert(
                    bucket,
                    Owned {
                        set: owned.set.union(&prev),
                        api_version: version,
                        time,
                    },
                );
                managed.remove(&id);
                len -= 1;
            }
            None => {
                first_by_version.insert(version, id);
            }
        }
    }
}

/// Result of [`apply`].
#[derive(Clone, Debug)]
pub struct Applied {
    /// The new object (`metadata.managedFields` stripped); equals the live
    /// object when the apply was a no-op.
    pub object: Value,
    /// `false` when the object itself did not change (only ownership may
    /// have).
    pub changed: bool,
    /// The new `metadata.managedFields`.
    pub managed_fields: Vec<ManagedFieldsEntry>,
}

/// `gvk.String()` of a configuration (`group/version, Kind=kind`).
fn gvk_string(api_version: &str, kind: &str) -> String {
    let (g, v) = api_version.split_once('/').unwrap_or(("", api_version));
    format!("{g}/{v}, Kind={kind}")
}

/// Server-side apply of `config` by `t.manager` onto `live` (the empty
/// object of the kind when creating), owned by `(manager, Apply,
/// subresource)`.
///
/// * the configuration must name the served `apiVersion` / `kind` (`400
///   invalid object type: ...`) and must not carry `metadata.managedFields`
///   (`400`); undeclared fields, mistyped values, duplicate or key-less
///   associative-list elements fail typed conversion (`500 failed to create
///   typed patch object (...)`);
/// * fields this manager applied last time and dropped now are removed
///   unless another manager still owns them;
/// * a field set or changed while owned by another manager (any other
///   applier, or an updater — including this manager's own `Update`
///   identity) is a conflict: `409` with one `FieldManagerConflict` cause
///   per field unless `force`, which transfers ownership;
/// * other managers' entries are preserved (emptied ones dropped) and the
///   result is sorted like `sortEncodedManagedFields`.
pub fn apply(
    t: &Target<'_>,
    live: &Value,
    live_managed: &[ManagedFieldsEntry],
    config: &Value,
    force: bool,
) -> Result<Applied, SsaError> {
    let api_version = config
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    let kind = config.get("kind").and_then(Value::as_str).unwrap_or("");
    if api_version != t.api_version || kind != t.kind {
        return Err(bad_request(format!(
            "invalid object type: {}",
            gvk_string(api_version, kind)
        )));
    }
    if matches!(
        config.get("metadata").and_then(|m| m.get("managedFields")),
        Some(Value::List(_))
    ) {
        return Err(bad_request("metadata.managedFields must be nil"));
    }
    let initial_managed = decode(live_managed)
        .map_err(|e| internal(format!("failed to decode managed fields: {e}")))?;
    let live = clone_without_managed_fields(live);
    let (reg, ty) = (t.reg(), t.ty());
    let mut walker = ToSet::new(reg);
    walker.walk(ty, config, &mut Vec::new());
    if !walker.errs.is_empty() {
        let meta = config.get("metadata");
        let s = |k: &str| {
            meta.and_then(|m| m.get(k))
                .and_then(Value::as_str)
                .unwrap_or("")
        };
        let detail = if let [one] = walker.errs.as_slice() {
            one.clone()
        } else {
            let mut m = vec!["errors:".to_owned()];
            m.extend(walker.errs.iter().map(|e| format!("  {e}")));
            m.join("\n")
        };
        return Err(internal(format!(
            "failed to create typed patch object ({}/{}; {}): {detail}",
            s("namespace"),
            s("name"),
            gvk_string(api_version, kind)
        )));
    }
    // `LastAppliedManager`: if `kubectl` SSA hits conflicts that are all
    // accounted for by an unchanged `last-applied-configuration` annotation,
    // retry with `force = true`; if only some conflicts are accounted for,
    // surface only the remaining (out-of-band) conflicts.
    let mut applied = match apply_inner(t, &live, &initial_managed, config, &walker.set, force) {
        Ok(ok) => ok,
        Err(conflicts) => {
            if t.manager == KUBECTL_FIELD_MANAGER {
                if let Some(allowed) = allowed_conflicts_from_last_applied(t, &live) {
                    let remaining: Vec<(ManagerId, Path)> = conflicts
                        .iter()
                        .filter(|(_, p)| !allowed.has(&p.0))
                        .cloned()
                        .collect();
                    if remaining.is_empty() {
                        apply_inner(t, &live, &initial_managed, config, &walker.set, true)
                            .map_err(|c| conflict_error(&c))?
                    } else {
                        return Err(conflict_error(&remaining));
                    }
                } else {
                    return Err(conflict_error(&conflicts));
                }
            } else {
                return Err(conflict_error(&conflicts));
            }
        }
    };
    // `LastAppliedUpdater`: keep `last-applied-configuration` in sync when
    // `kubectl` SSA writes to an object that already carries the annotation.
    if t.manager == KUBECTL_FIELD_MANAGER && has_last_applied(&applied.object) {
        update_last_applied(&mut applied.object, config);
        applied.changed = !equals(&live, &applied.object);
    }
    Ok(applied)
}

/// Core `SkipNonApplied → StructuredMerge → ManagedFieldsUpdater → StripMeta`
/// apply step; returns raw `(ManagerId, Path)` conflicts so
/// `LastAppliedManager` can filter or auto-force CSA-owned fields.
fn apply_inner(
    t: &Target<'_>,
    live: &Value,
    initial_managed: &Managed,
    config: &Value,
    config_set: &FieldSet,
    force: bool,
) -> Result<Applied, Vec<(ManagerId, Path)>> {
    let mut managed = initial_managed.clone();
    if managed.is_empty() && has_uid(live) {
        before_first_apply(t, live, &mut managed);
    }
    // After the before-first-apply check: upstream's `skipNonApplied`
    // wrapper sees the stored entries before structured-merge drops any.
    drop_other_group_managers(t, &mut managed);
    let (reg, ty) = (t.reg(), t.ty());
    let me = ManagerId::new(
        effective_manager(t.manager),
        OPERATION_APPLY,
        t.api_version,
        t.subresource,
    );
    let merged = merge(reg, ty, Some(live), Some(config)).unwrap_or_default();
    let last = managed.get(&me).cloned();
    let time = last.as_ref().and_then(|o| o.time);
    managed.insert(
        me.clone(),
        Owned {
            set: t.scope.filter(config_set),
            api_version: t.api_version.to_owned(),
            time,
        },
    );
    let merged = match &last {
        Some(l) => prune(t, merged, &managed, &l.set),
        None => merged,
    };
    update_owners(t, live, &merged, &mut managed, &me, force)?;
    let changed = !equals(live, &merged);
    if let Some(o) = managed.get_mut(&me) {
        if changed {
            o.time = Some(t.now);
        }
        strip_meta_in_place(&mut o.set);
        if o.set.is_empty() {
            managed.remove(&me);
        }
    }
    Ok(Applied {
        object: if changed { merged } else { live.clone() },
        changed,
        managed_fields: encode(&managed),
    })
}

/// `lastAppliedManager.allowedConflictsFromLastApplied`: returns the set of
/// fields recorded in `live`'s `last-applied-configuration` annotation whose
/// current values in `live` still match that annotation (unchanged out-of-band).
fn allowed_conflicts_from_last_applied(t: &Target<'_>, live: &Value) -> Option<FieldSet> {
    let raw = last_applied_annotation(live)?;
    let parsed = Value::from_json(raw.as_bytes(), rk_dyndoc::ParseLimits::default()).ok()?;
    if !matches!(parsed, Value::Map(_)) {
        return None;
    }
    let la_api_version = parsed.get("apiVersion").and_then(Value::as_str)?;
    let la_kind = parsed.get("kind").and_then(Value::as_str)?;
    if la_api_version != t.api_version || la_kind != t.kind {
        return None;
    }
    let (reg, ty) = (t.reg(), t.ty());
    // Upstream `lastappliedmanager.go:112`: strictly convert/validate `live`
    // against the target schema (including associative-list key uniqueness)
    // before granting any migration exception; fail closed if invalid.
    let mut live_walker = ToSet::validate_only(reg);
    live_walker.walk(ty, live, &mut Vec::new());
    if !live_walker.errs.is_empty() {
        return None;
    }
    let mut walker = ToSet::new(reg);
    walker.walk(ty, &parsed, &mut Vec::new());
    if !walker.errs.is_empty() {
        return None;
    }
    let cmp = compare(reg, ty, &parsed, live);
    Some(
        walker
            .set
            .difference(&cmp.modified)
            .difference(&cmp.added)
            .difference(&cmp.removed),
    )
}

/// Non-empty `metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"]`.
fn last_applied_annotation(obj: &Value) -> Option<&str> {
    obj.get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(LAST_APPLIED_CONFIG_ANNOTATION))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// `lastAppliedUpdater.hasLastApplied`.
fn has_last_applied(obj: &Value) -> bool {
    last_applied_annotation(obj).is_some()
}

/// Bounded streaming JSON encoder for `last-applied-configuration` that
/// aborts early as soon as the output would exceed `limit` bytes without
/// cloning or materializing oversized configurations.
struct BoundedJsonBuf {
    buf: Vec<u8>,
    scratch: Vec<u8>,
    limit: usize,
}

const MAX_LAST_APPLIED_DEPTH: usize = 512;
const LAST_APPLIED_STR_CHUNK: usize = 4096;

impl BoundedJsonBuf {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::with_capacity(limit.min(256).saturating_add(1)),
            scratch: Vec::new(),
            limit,
        }
    }

    fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.buf.len())
    }

    fn push_byte(&mut self, b: u8) -> Result<(), ()> {
        if self.buf.len() >= self.limit {
            return Err(());
        }
        self.buf.push(b);
        Ok(())
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), ()> {
        if bytes.len() > self.remaining() {
            return Err(());
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    fn write_json_str(&mut self, s: &str) -> Result<(), ()> {
        // Escaped JSON string is always at least `s.len() + 2` bytes.
        if s.len().saturating_add(2) > self.remaining() {
            return Err(());
        }
        self.push_byte(b'"')?;
        let mut rest = s;
        while !rest.is_empty() {
            let mut end = rest.len().min(LAST_APPLIED_STR_CHUNK);
            while end > 0 && !rest.is_char_boundary(end) {
                end -= 1;
            }
            let (Some(chunk), Some(tail)) = (rest.get(..end), rest.get(end..)) else {
                return Err(());
            };
            if chunk.is_empty() {
                return Err(());
            }
            self.scratch.clear();
            rk_api_meta::write_json_string(chunk, &mut self.scratch);
            let Some(inner) = self.scratch.get(1..self.scratch.len().saturating_sub(1)) else {
                return Err(());
            };
            if inner.len() > self.remaining() {
                return Err(());
            }
            self.buf.extend_from_slice(inner);
            rest = tail;
        }
        self.push_byte(b'"')
    }

    fn write_value(&mut self, v: &Value, depth: usize) -> Result<(), ()> {
        if depth > MAX_LAST_APPLIED_DEPTH {
            return Err(());
        }
        match v {
            Value::Null => self.write_bytes(b"null"),
            Value::Bool(true) => self.write_bytes(b"true"),
            Value::Bool(false) => self.write_bytes(b"false"),
            Value::Int(i) => {
                use std::io::Write as _;
                self.scratch.clear();
                write!(&mut self.scratch, "{i}").map_err(|_| ())?;
                if self.scratch.len() > self.remaining() {
                    return Err(());
                }
                self.buf.extend_from_slice(&self.scratch);
                Ok(())
            }
            Value::Float(f) => {
                self.scratch.clear();
                rk_api_meta::write_json_float(*f, &mut self.scratch);
                if self.scratch.len() > self.remaining() {
                    return Err(());
                }
                self.buf.extend_from_slice(&self.scratch);
                Ok(())
            }
            Value::Str(s) => self.write_json_str(s),
            Value::List(l) => {
                self.push_byte(b'[')?;
                for (i, elem) in l.iter().enumerate() {
                    if i > 0 {
                        self.push_byte(b',')?;
                    }
                    self.write_value(elem, depth + 1)?;
                }
                self.push_byte(b']')
            }
            Value::Map(m) => {
                self.push_byte(b'{')?;
                for (i, (k, val)) in m.iter().enumerate() {
                    if i > 0 {
                        self.push_byte(b',')?;
                    }
                    self.write_json_str(k)?;
                    self.push_byte(b':')?;
                    self.write_value(val, depth + 1)?;
                }
                self.push_byte(b'}')
            }
        }
    }

    fn write_annotations_map(
        &mut self,
        anns: &BTreeMap<String, Value>,
        depth: usize,
    ) -> Result<(), ()> {
        self.push_byte(b'{')?;
        let mut first = true;
        for (k, v) in anns {
            if k.as_str() == LAST_APPLIED_CONFIG_ANNOTATION {
                continue;
            }
            if !core::mem::replace(&mut first, false) {
                self.push_byte(b',')?;
            }
            self.write_json_str(k)?;
            self.push_byte(b':')?;
            // Upstream `unstructured/helpers.go`: `null` annotation map values
            // serialize as `""`.
            if v.is_null() {
                self.write_bytes(b"\"\"")?;
            } else {
                self.write_value(v, depth + 1)?;
            }
        }
        self.push_byte(b'}')
    }

    fn write_metadata_map(
        &mut self,
        meta: &BTreeMap<String, Value>,
        depth: usize,
    ) -> Result<(), ()> {
        self.push_byte(b'{')?;
        let mut first = true;
        for (k, v) in meta {
            if k.as_str() == "annotations" {
                match v {
                    Value::Null => continue,
                    Value::Map(anns) => {
                        if !core::mem::replace(&mut first, false) {
                            self.push_byte(b',')?;
                        }
                        self.write_json_str(k)?;
                        self.push_byte(b':')?;
                        self.write_annotations_map(anns, depth + 1)?;
                    }
                    other => {
                        if !core::mem::replace(&mut first, false) {
                            self.push_byte(b',')?;
                        }
                        self.write_json_str(k)?;
                        self.push_byte(b':')?;
                        self.write_value(other, depth + 1)?;
                    }
                }
                continue;
            }
            if !core::mem::replace(&mut first, false) {
                self.push_byte(b',')?;
            }
            self.write_json_str(k)?;
            self.push_byte(b':')?;
            self.write_value(v, depth + 1)?;
        }
        self.push_byte(b'}')
    }

    fn write_root(&mut self, config: &Value) -> Result<(), ()> {
        let Value::Map(root) = config else {
            return self.write_value(config, 0);
        };
        self.push_byte(b'{')?;
        for (i, (k, v)) in root.iter().enumerate() {
            if i > 0 {
                self.push_byte(b',')?;
            }
            self.write_json_str(k)?;
            self.push_byte(b':')?;
            if k.as_str() == "metadata" {
                if let Value::Map(meta) = v {
                    self.write_metadata_map(meta, 1)?;
                    continue;
                }
            }
            self.write_value(v, 1)?;
        }
        self.push_byte(b'}')
    }
}

/// Encodes `config` for `last-applied-configuration` (compact JSON with nested
/// `last-applied-configuration` stripped, `null` annotation values normalized
/// to `""`, plus trailing `\n` matching upstream `unstructured/helpers.go`)
/// iff the JSON payload fits within `max_json_bytes` (so the returned string
/// is at most `max_json_bytes + 1` bytes).
pub(super) fn encode_last_applied_bounded(config: &Value, max_json_bytes: usize) -> Option<String> {
    let mut writer = BoundedJsonBuf::new(max_json_bytes);
    writer.write_root(config).ok()?;
    writer.buf.push(b'\n');
    String::from_utf8(writer.buf).ok()
}

/// `internal.SetLastApplied`: updates `last-applied-configuration` on `obj`
/// using a bounded streaming encoder capped to the remaining
/// `TOTAL_ANNOTATION_SIZE_LIMIT` (`256 KiB`) budget; drops the annotation if
/// total annotation size (including the trailing `\n`) would exceed the limit.
fn update_last_applied(obj: &mut Value, config: &Value) {
    let Some(anns_map) = obj
        .as_map_mut()
        .and_then(|m| m.get_mut("metadata"))
        .and_then(Value::as_map_mut)
        .and_then(|m| m.get_mut("annotations"))
        .and_then(Value::as_map_mut)
    else {
        return;
    };
    // Match upstream `unstructured/helpers.go`: `null` annotation map values
    // become `""` when reading/writing annotations and computing total size.
    let mut other_bytes = 0_usize;
    for (k, v) in anns_map.iter_mut() {
        if v.is_null() {
            *v = Value::Str(String::new());
        }
        if k.as_str() != LAST_APPLIED_CONFIG_ANNOTATION {
            other_bytes = other_bytes
                .saturating_add(k.len())
                .saturating_add(v.as_str().map_or(0, str::len));
        }
    }
    let overhead = other_bytes
        .saturating_add(LAST_APPLIED_CONFIG_ANNOTATION.len())
        .saturating_add(1); // trailing '\n'
    let Some(json_budget) =
        rk_api_meta::validation::TOTAL_ANNOTATION_SIZE_LIMIT.checked_sub(overhead)
    else {
        anns_map.remove(LAST_APPLIED_CONFIG_ANNOTATION);
        return;
    };
    if let Some(encoded) = encode_last_applied_bounded(config, json_budget) {
        anns_map.insert(
            LAST_APPLIED_CONFIG_ANNOTATION.to_owned(),
            Value::Str(encoded),
        );
    } else {
        anns_map.remove(LAST_APPLIED_CONFIG_ANNOTATION);
    }
}

/// `true` when the object exists (`hasUID`).
fn has_uid(v: &Value) -> bool {
    v.get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .is_some_and(|u| !u.is_empty())
}

/// `skipNonAppliedManager.Apply`: the first apply onto an existing object
/// without managed fields (a legacy object, or one whose ownership was
/// reset with `[]` / `[{}]`) first records every populated field (within
/// the operation's scope) as owned by `before-first-apply` (`Update`), as
/// the update from the empty object to the live one, so a conflicting
/// change by the applier is a `409` unless forced.
fn before_first_apply(t: &Target<'_>, live: &Value, managed: &mut Managed) {
    let empty_map = Value::Map(BTreeMap::new());
    let empty = t.empty.unwrap_or(&empty_map);
    let cmp = compare(t.reg(), t.ty(), empty, live);
    let mut set = cmp.changed();
    t.scope.filter_in_place(&mut set);
    strip_meta_in_place(&mut set);
    if set.is_empty() {
        return;
    }
    managed.insert(
        ManagerId::new(
            BEFORE_FIRST_APPLY,
            OPERATION_UPDATE,
            t.api_version,
            t.subresource,
        ),
        Owned {
            set,
            api_version: t.api_version.to_owned(),
            // `managedFieldsUpdater.Update` stamps the entry it creates.
            time: Some(t.now),
        },
    );
}

/// Outcome of [`track_update`].
#[derive(Clone, Debug, PartialEq)]
pub enum Tracked {
    /// The new `metadata.managedFields` (empty = none).
    Managed(Vec<ManagedFieldsEntry>),
    /// The managed fields could not be decoded: the object keeps whatever
    /// `metadata.managedFields` the request carried (`FieldManager.Update`
    /// returns the new object untouched).
    Untouched,
}

/// Inputs of [`track_update`].
#[derive(Clone, Copy, Debug)]
pub struct UpdateInput<'a> {
    /// The live object (the empty object of the kind on create).
    pub live: &'a Value,
    /// `metadata.managedFields` of the live object.
    pub live_managed: &'a [ManagedFieldsEntry],
    /// The `metadata.uid` of the live object (`""` on create).
    pub live_uid: &'a str,
    /// The object being written.
    pub new: &'a Value,
    /// `metadata.managedFields` the request carried.
    pub new_managed: &'a [ManagedFieldsEntry],
}

/// Opaque pre-decoded base `managedFields` map produced by
/// [`prepare_track_update`] and consumed by [`track_update_with_base`].
pub struct PreparedManaged(Managed);

/// Pre-resolved base ownership from [`prepare_track_update`], allowing callers
/// to detect the `skipNonApplied` and invalid-`managedFields` early exits
/// BEFORE converting `live` and `new` objects into [`Value`] trees.
pub enum TrackBase {
    /// Proceed with diffing against this decoded base ownership map.
    Track(PreparedManaged),
    /// Early exit — return this [`Tracked`] result immediately without
    /// converting or diffing `live` and `new`.
    Done(Tracked),
}

/// Resolves the base `managedFields` ownership and checks the
/// `skipNonAppliedManager` early-exit condition using only metadata slices,
/// before callers allocate [`Value`] trees for `live` and `new`.
#[must_use]
pub fn prepare_track_update(
    subresource: &str,
    live_managed: &[ManagedFieldsEntry],
    live_uid: &str,
    new_managed: &[ManagedFieldsEntry],
) -> TrackBase {
    let base = if !subresource.is_empty() {
        decode(live_managed)
    } else if is_reset(new_managed) {
        Ok(Managed::new())
    } else {
        match decode(new_managed) {
            Ok(m) if !m.is_empty() => Ok(m),
            _ => decode(live_managed),
        }
    };
    let Ok(managed) = base else {
        return TrackBase::Done(Tracked::Untouched);
    };
    if managed.is_empty() && !live_uid.is_empty() {
        return TrackBase::Done(Tracked::Managed(Vec::new()));
    }
    TrackBase::Track(PreparedManaged(managed))
}

/// Field tracking of a non-apply write (`Create`, `Update`, every PATCH
/// flavour, `status` / `scale` / `finalize` subresources) by
/// `(manager, Update, apiVersion, subresource)`:
///
/// * the base ownership is the request's `managedFields` on the main
///   resource when present and decodable (`[{}]` resets it), the live
///   object's otherwise and always on a subresource (`decodeLiveOrNew`);
/// * an update of an object without managed fields stays untracked
///   (`skipNonAppliedManager`), a create is always tracked;
/// * the fields the write added or modified move to the writer (stripped
///   from every other manager, appliers included, so the next apply of a
///   changed field conflicts unless forced), removed fields leave every
///   manager, and empty entries are pruned;
/// * the writer's entry is unioned with its previous ownership and
///   time-stamped only when it took fields; update managers are capped at
///   [`MAX_UPDATE_MANAGERS`] (`ancient-changes`).
pub fn track_update(t: &Target<'_>, input: &UpdateInput<'_>) -> Tracked {
    match prepare_track_update(
        t.subresource,
        input.live_managed,
        input.live_uid,
        input.new_managed,
    ) {
        TrackBase::Done(done) => done,
        TrackBase::Track(managed) => track_update_with_base(t, managed, input.live, input.new),
    }
}

/// Completes [`track_update`] given a pre-resolved `managed` map from
/// [`prepare_track_update`].
pub fn track_update_with_base(
    t: &Target<'_>,
    PreparedManaged(mut managed): PreparedManaged,
    live: &Value,
    new: &Value,
) -> Tracked {
    let cmp = compare_without_managed_fields(t, live, new);
    let cur = ManagerId::new(
        "\u{0}current-operation",
        OPERATION_UPDATE,
        t.api_version,
        "",
    );
    let Ok(cmp) = update_owners_from(t, cmp, &mut managed, &cur, true) else {
        return Tracked::Untouched;
    };
    let mut took = cmp.modified.union(&cmp.added);
    t.scope.filter_in_place(&mut took);
    strip_meta_in_place(&mut took);
    if !took.is_empty() {
        let me = ManagerId::new(
            effective_manager(t.manager),
            OPERATION_UPDATE,
            t.api_version,
            t.subresource,
        );
        let prev = managed.get(&me).map(|o| o.set.clone()).unwrap_or_default();
        managed.insert(
            me,
            Owned {
                set: took.union(&prev),
                api_version: t.api_version.to_owned(),
                time: Some(t.now),
            },
        );
    }
    cap_update_managers(&mut managed);
    Tracked::Managed(encode(&managed))
}

/// Field path of `replicas` in the `autoscaling/v1.Scale` subresource.
const SCALE_REPLICAS: [&str; 2] = ["spec", "replicas"];

/// `apiVersion` of the `Scale` subresource.
pub const SCALE_API_VERSION: &str = "autoscaling/v1";

fn path_of(names: &[&str]) -> Vec<PathElement> {
    names.iter().map(|n| PathElement::field(n)).collect()
}

/// `(manager, operation, subresource, update_api_version)`: upstream
/// `BuildManagerIdentifier` (`apimachinery/pkg/util/managedfields/internal/managedfields.go:146-150`)
/// omits `apiVersion` for `Apply` managers (stable across versions) and
/// includes `apiVersion` for `Update` managers (so a `/scale` Update entry in
/// `Scale` space carries `autoscaling/v1` and never collides with a parent
/// version's Update entry, remapping `hpa` to the request version at
/// `scalehandler.go:127-159`).
#[derive(Clone, Copy, Debug, Eq)]
struct ScaleKey<'a>(&'a str, &'a str, &'a str, &'a str);

impl PartialEq for ScaleKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(test)]
        SCALE_KEY_COMPARISONS.with(|c| c.set(c.get() + 1));
        (self.0, self.1, self.2, self.3) == (other.0, other.1, other.2, other.3)
    }
}

#[cfg(test)]
thread_local! {
    /// Number of [`ScaleKey`] comparisons on this thread (complexity
    /// regression test of the `Scale` ownership mapping).
    pub(crate) static SCALE_KEY_COMPARISONS: core::cell::Cell<u64> =
        const { core::cell::Cell::new(0) };
}

impl Ord for ScaleKey<'_> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        #[cfg(test)]
        SCALE_KEY_COMPARISONS.with(|c| c.set(c.get() + 1));
        (self.0, self.1, self.2, self.3).cmp(&(other.0, other.1, other.2, other.3))
    }
}

impl PartialOrd for ScaleKey<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn scale_key(id: &ManagerId) -> ScaleKey<'_> {
    let ver = if id.operation == OPERATION_APPLY {
        ""
    } else {
        &id.api_version
    };
    ScaleKey(&id.manager, &id.operation, &id.subresource, ver)
}

/// `ScaleHandler.ToSubresource`: the parent's managers that own the
/// replicas path (`replicas`, e.g. `["spec", "replicas"]` in the parent's
/// `parent_api_version`) become `Scale` managers owning `.spec.replicas`
/// (same identity and time); every other entry is dropped.
pub fn scale_to_subresource(
    parent: &[ManagedFieldsEntry],
    parent_api_version: &str,
    replicas: &[&str],
) -> Result<Vec<ManagedFieldsEntry>, SsaError> {
    scale_to_subresource_versions(parent, &[(parent_api_version, Some(replicas))])
}

/// `ScaleHandler.ToSubresource` across every declared parent API version
/// (`staging/src/k8s.io/apimachinery/pkg/util/managedfields/scalehandler.go:62-90`,
/// `staging/src/k8s.io/apiextensions-apiserver/pkg/apiserver/customresource_handler.go:708`):
/// each parent manager whose `apiVersion` appears in `parent_paths` with a
/// `Some(replicas)` path and owns that path becomes a `Scale` manager owning
/// `.spec.replicas` (same identity and time); every other entry is dropped.
pub fn scale_to_subresource_versions(
    parent: &[ManagedFieldsEntry],
    parent_paths: &[(&str, Option<&[&str]>)],
) -> Result<Vec<ManagedFieldsEntry>, SsaError> {
    let pm =
        decode(parent).map_err(|e| internal(format!("failed to decode managed fields: {e}")))?;
    let mut version_paths: BTreeMap<&str, Option<Vec<PathElement>>> = BTreeMap::new();
    for &(ver, segs) in parent_paths {
        version_paths.insert(ver, segs.map(path_of));
    }
    let mut scale_set = FieldSet::new();
    scale_set.insert(&path_of(&SCALE_REPLICAS));
    let mut out = Managed::new();
    for (id, o) in &pm {
        let Some(Some(path)) = version_paths.get(o.api_version.as_str()) else {
            continue;
        };
        if !o.set.has(path) {
            continue;
        }
        out.insert(
            ManagerId::new(
                &id.manager,
                &id.operation,
                SCALE_API_VERSION,
                &id.subresource,
            ),
            Owned {
                set: scale_set.clone(),
                api_version: SCALE_API_VERSION.to_owned(),
                time: o.time,
            },
        );
    }
    Ok(encode(&out))
}

/// `ScaleHandler.ToParent`: the parent's managed fields after a `Scale`
/// write whose result ownership is `scale`.
///
/// * A parent manager owning the replicas path keeps its entry as is while
///   it is still a `Scale` manager, and otherwise loses the path (the
///   entry is dropped once empty); every other parent entry is kept.
/// * A `Scale` manager that is not such a parent owner becomes a parent
///   manager of just the replicas path (in the parent's apiVersion) only
///   when its `Scale` entry owns `.spec.replicas` — a `Scale` apply of
///   metadata alone claims nothing on the parent. Its time is the prior
///   parent entry's of the same identity (none for a new manager), like
///   upstream's `decodedParentEntries.Times()[manager]`.
///
/// Identities are indexed once, so mapping `N` managers is `O(N log N)`.
pub fn scale_from_subresource(
    parent: &[ManagedFieldsEntry],
    scale: &[ManagedFieldsEntry],
    parent_api_version: &str,
    replicas: &[&str],
) -> Result<Vec<ManagedFieldsEntry>, SsaError> {
    scale_from_subresource_versions(
        parent,
        scale,
        parent_api_version,
        replicas,
        &[(parent_api_version, Some(replicas))],
    )
}

/// `ScaleHandler.ToParent` across every declared parent API version
/// (`scalehandler.go:94-162`, `customresource_handler.go:708`,
/// `managedfields.go:146-150`):
///
/// * Parent entries whose `apiVersion` is NOT in `parent_paths` (retired /
///   undeclared CRD versions) are dropped (`scalehandler.go:113-116`).
/// * Parent entries whose `apiVersion` is in `parent_paths` with `None`
///   (`/scale` disabled on that version) are kept as-is (`scalehandler.go:121`).
/// * Displaced owners (including `Update` managers whose parent `apiVersion`
///   differs from `autoscaling/v1`) lose their own version's replicas path,
///   and newly recorded `Scale` replicas owners are written under
///   `parent_api_version` at `replicas`.
pub fn scale_from_subresource_versions(
    parent: &[ManagedFieldsEntry],
    scale: &[ManagedFieldsEntry],
    parent_api_version: &str,
    replicas: &[&str],
    parent_paths: &[(&str, Option<&[&str]>)],
) -> Result<Vec<ManagedFieldsEntry>, SsaError> {
    struct ParentScaleInfo {
        time: Option<Time>,
        kept_replicas: bool,
    }
    let dec = |e: &[ManagedFieldsEntry]| {
        decode(e).map_err(|err| internal(format!("failed to decode managed fields: {err}")))
    };
    let pm = dec(parent)?;
    let sm = dec(scale)?;
    let req_path = path_of(replicas);
    let scale_path = path_of(&SCALE_REPLICAS);
    let mut req_replicas_set = FieldSet::new();
    req_replicas_set.insert(&req_path);
    let mut version_paths: BTreeMap<&str, Option<(Vec<PathElement>, FieldSet)>> = BTreeMap::new();
    for &(ver, segs) in parent_paths {
        let entry = segs.map(|segs| {
            let p = path_of(segs);
            let mut s = FieldSet::new();
            s.insert(&p);
            (p, s)
        });
        version_paths.insert(ver, entry);
    }
    version_paths
        .entry(parent_api_version)
        .or_insert_with(|| Some((req_path.clone(), req_replicas_set.clone())));
    let scale_present: BTreeSet<ScaleKey<'_>> = sm.keys().map(scale_key).collect();
    let mut parent_info: BTreeMap<ScaleKey<'_>, ParentScaleInfo> = BTreeMap::new();
    let mut out = Managed::new();
    for (id, o) in &pm {
        let Some(ver_entry) = version_paths.get(o.api_version.as_str()) else {
            // Upstream `scalehandler.go:113-116`: drop parent entries whose
            // `apiVersion` is no longer declared by the CRD / resource.
            continue;
        };
        let key = scale_key(id);
        let is_req_ver = o.api_version == parent_api_version;
        let info = parent_info.entry(key).or_insert(ParentScaleInfo {
            time: o.time,
            kept_replicas: false,
        });
        if is_req_ver {
            info.time = o.time;
        }
        let mut o = o.clone();
        if let Some((ver_path, ver_set)) = ver_entry {
            if o.set.has(ver_path) {
                if !scale_present.contains(&key) {
                    o.set = o.set.difference(ver_set);
                    if o.set.is_empty() {
                        continue;
                    }
                } else {
                    info.kept_replicas = true;
                }
            }
        }
        out.insert(id.clone(), o);
    }
    for (id, o) in &sm {
        if !o.set.has(&scale_path) {
            continue;
        }
        let key = scale_key(id);
        let info = parent_info.get(&key);
        if info.is_some_and(|i| i.kept_replicas) {
            continue;
        }
        let target_id = ManagerId::new(
            &id.manager,
            &id.operation,
            parent_api_version,
            &id.subresource,
        );
        match out.get_mut(&target_id) {
            Some(existing) if existing.api_version == parent_api_version => {
                if !existing.set.has(&req_path) {
                    existing.set = existing.set.union(&req_replicas_set);
                }
            }
            _ => {
                out.insert(
                    target_id,
                    Owned {
                        set: req_replicas_set.clone(),
                        api_version: parent_api_version.to_owned(),
                        time: info.and_then(|i| i.time),
                    },
                );
            }
        }
    }
    Ok(encode(&out))
}

/// `ToFieldSet` of a whole object (diagnostics and tests).
#[must_use]
pub fn field_set(descriptor: MessageDescriptor, v: &Value) -> FieldSet {
    let reg = descriptor.registry();
    to_field_set(reg, root(reg, descriptor.msg()), v)
}

/// The conflicts a `force=false` apply would report (`manager`, `path`) —
/// convenience for callers that render their own diagnostics.
#[must_use]
pub fn conflicts_of(err: &SsaError) -> Vec<Conflict> {
    err.status()
        .details
        .as_ref()
        .map(|d| {
            d.causes
                .iter()
                .filter(|c| c.reason == CAUSE_FIELD_MANAGER_CONFLICT)
                .map(|c| Conflict {
                    manager: c
                        .message
                        .strip_prefix("conflict with ")
                        .unwrap_or(&c.message)
                        .to_owned(),
                    path: c.field.clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}
