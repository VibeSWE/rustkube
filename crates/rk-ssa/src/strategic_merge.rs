//! Kubernetes strategic merge patch (`application/strategic-merge-patch+json`),
//! a port of `k8s.io/apimachinery/pkg/util/strategicpatch` `mergeMap` with the
//! apiserver's options (`MergeParallelList: true, IgnoreUnmatchedNulls: true`),
//! driven by the generated `SMP` descriptor rows (`patchStrategy`,
//! `patchMergeKey`) instead of Go struct tags.
//!
//! Semantics (all upstream):
//!
//! * maps merge recursively; `null` deletes a key; a value whose JSON type
//!   differs from the live one (or a key the live object lacks) is taken from
//!   the patch with `null` members discarded and `$patch` directives removed
//!   recursively (`removeDirectives`: a directive-bearing map is dropped, so
//!   deleting from a previously absent list yields `[]`, and a value that is
//!   itself a directive map deletes the key); `patchStrategy=replace` maps and
//!   atomic lists are replaced by the patch value verbatim;
//! * `{"$patch": "replace", ...}` replaces a map, `{"$patch": "delete"}` empties
//!   it, any other `$patch` value is `unknown patch type`;
//! * `$retainKeys: [...]` drops live keys not listed (a non-list, an object /
//!   array element, or a patch key outside the list is **400**);
//! * `patchStrategy=merge` lists of maps merge items by `patchMergeKey`
//!   (`{"<key>": v, "$patch": "delete"}` deletes, `{"$patch": "replace"}`
//!   anywhere replaces the list with the other items, `{"$patch": "merge"}` is
//!   rejected), new items are kept verbatim, and the result is re-ordered
//!   (patch items in patch order interleaved with live-only items in live
//!   order); merge lists of scalars are de-duplicated set unions;
//! * `$deleteFromPrimitiveList/<f>: [...]` removes scalars from list `<f>`;
//!   `$setElementOrder/<f>: [...]` fixes the final order of list `<f>`;
//!   malformed directive keys, and object / array elements in the order list
//!   of a primitive list, are **400**;
//! * lists of lists are `ErrNoListOfLists` (generic **422**); every other
//!   failure (missing merge key, mixed element types, unknown `$patch`) is an
//!   un-typed Go error the apiserver returns as **500** with an empty reason.
//!
//! Upstream iterates the patch map in Go's random order; this port visits
//! keys in sorted order (so `$deleteFromPrimitiveList/<f>` runs before `<f>`).
//!
//! Complexity: each map merge indexes the live members once (hash index for
//! wide maps), so merging `M` patch keys into an `N`-key map (a ConfigMap
//! `data` with thousands of entries) is O(N + M), not O(N x M). The merged
//! document is bounded by [`PatchLimits::max_depth`] (recursion *and* newly
//! inserted / replaced subtrees).
//!
//! [`crate::FieldValidation`]: the body is decoded case-sensitively in every
//! mode (decode errors are **400** with the bare decode detail); under `Warn`
//! / `Strict` duplicate members are strict errors. Unknown-field strict
//! errors come from the typed `FromUnstructured` decode, which belongs to the
//! request pipeline.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rk_dyndoc::{DynDoc, ValueKind, ValueRef};

use crate::PatchLimits;
use crate::error::{PatchError, bad_request, invalid, unknown};
use crate::gofmt::{go_kind, go_s, go_v, go_v_list, json_kind};
use crate::ov::{
    ItemKey, Key, Map, Ov, Scalar, View, depth_within, finish, map_position, map_take,
};
use crate::registry::{MessageDescriptor, PatchMeta, Registry, Ty, lookup_slice, lookup_struct};
use crate::validation::{DecodeMsg, FieldValidation, Patched, StrictErrors, conclude, parse};

const DIRECTIVE: &str = "$patch";
const RETAIN_KEYS: &str = "$retainKeys";
const DELETE_PRIMITIVE_PREFIX: &str = "$deleteFromPrimitiveList";
const SET_ORDER_PREFIX: &str = "$setElementOrder";

const ERR_RETAIN_KEYS: &str = "invalid patch format of retainKeys";
const ERR_PRIMITIVE_LIST: &str = "invalid patch format of primitive list";
const ERR_SET_ORDER: &str = "invalid patch format of setElementOrder list";
const ERR_LIST_OF_LISTS: &str = "lists of lists are not supported";
const ERR_BAD_DOC: &str = "invalid JSON document";

/// Parses `patch` and applies it to `original` as type `desc` under the
/// apiserver default [`FieldValidation::Warn`] (warnings dropped).
pub fn apply(
    original: &DynDoc,
    patch: &[u8],
    desc: MessageDescriptor,
    limits: &PatchLimits,
) -> Result<DynDoc, PatchError> {
    apply_with_validation(original, patch, desc, FieldValidation::default(), limits).map(|p| p.doc)
}

/// Parses `patch` and applies it to `original` as type `desc` under `fv`.
pub fn apply_with_validation(
    original: &DynDoc,
    patch: &[u8],
    desc: MessageDescriptor,
    fv: FieldValidation,
    limits: &PatchLimits,
) -> Result<Patched, PatchError> {
    let mut strict = StrictErrors::default();
    let doc = parse(patch, limits.parse, fv, "", DecodeMsg::Detail, &mut strict)?;
    conclude(apply_doc(original, &doc, desc, limits)?, strict, fv)
}

/// Applies an already-parsed strategic merge patch to `original` as `desc`.
pub fn apply_doc(
    original: &DynDoc,
    patch: &DynDoc,
    desc: MessageDescriptor,
    limits: &PatchLimits,
) -> Result<DynDoc, PatchError> {
    let (o, p) = (original.root_ref(), patch.root_ref());
    match p.kind() {
        ValueKind::Object => {}
        ValueKind::Null => {
            // A no-op patch still returns the original: bound it exactly like
            // the `{}` path does.
            let unchanged = Ov::Ref(o);
            if depth_within(&unchanged, limits.max_depth).is_none() {
                return Err(too_deep(limits.max_depth));
            }
            return finish(&unchanged);
        }
        k => {
            return Err(bad_request(format!(
                "json: cannot unmarshal {} into Go value of type map[string]interface {{}}",
                json_kind(k)
            )));
        }
    }
    let (Ok(orig), Ok(pm)) = (Ov::Ref(o).into_map(), Ov::Ref(p).into_map()) else {
        return Err(bad_request(ERR_BAD_DOC));
    };
    let ctx = Ctx {
        reg: desc.registry(),
        max_depth: limits.max_depth,
    };
    let merged = Ov::Obj(ctx.merge_map(orig, pm, Ty::Struct(desc.msg()), 0)?);
    if depth_within(&merged, limits.max_depth).is_none() {
        return Err(too_deep(limits.max_depth));
    }
    finish(&merged)
}

#[cold]
#[inline(never)]
fn too_deep(max: usize) -> PatchError {
    unknown(format!("strategic merge patch exceeds maximum depth {max}"))
}

/// Ordering key of a list item: its merge-key value (maps) or itself (scalars).
type OrdKey<'a> = Option<Scalar<'a>>;

struct Ctx {
    reg: &'static Registry,
    max_depth: usize,
}

fn no_merge_key(item: &Ov<'_>, key: &str) -> PatchError {
    unknown(format!(
        "map: {} does not contain declared merge key: {key}",
        go_v(item)
    ))
}

fn bad_arg_type(expected: &str, actual: ValueKind) -> PatchError {
    unknown(format!(
        "expected a {expected}, but received a {}",
        go_kind(actual)
    ))
}

fn bad_patch_type(directive: &Ov<'_>, item: &Ov<'_>) -> PatchError {
    unknown(format!(
        "unknown patch type: {} in map: {}",
        go_s(directive),
        go_v(item)
    ))
}

fn uncomparable() -> PatchError {
    unknown("runtime error: comparing uncomparable type map[string]interface {}")
}

/// `extractKey`: `"<prefix>/<key>"` -> `<key>` (borrowing when possible).
fn extract_key<'a>(k: &Key<'a>, prefix: &str, err: &str) -> Result<Key<'a>, PatchError> {
    let ok = k.split_once('/').is_some_and(|(head, _)| head == prefix);
    if !ok {
        return Err(bad_request(err));
    }
    let start = prefix.len() + 1;
    Ok(match k {
        Key::Borrowed(s) => {
            let s: &'a str = s;
            Key::Borrowed(s.get(start..).unwrap_or(""))
        }
        Key::Owned(s) => Key::Owned(s.get(start..).unwrap_or("").to_owned()),
    })
}

/// Merge-key value of a map item, validated like `validateMergeKeyInLists`.
fn map_key<'a>(item: &Ov<'a>, key: &str) -> Result<Scalar<'a>, PatchError> {
    match item.item_key(key) {
        ItemKey::Key(s) => Ok(s),
        ItemKey::NotMap(k) => Err(bad_arg_type("map", k)),
        ItemKey::Missing => Err(no_merge_key(item, key)),
        ItemKey::Uncomparable => Err(uncomparable()),
    }
}

fn map_keys<'a>(items: &[Ov<'a>], key: &str) -> Result<Vec<OrdKey<'a>>, PatchError> {
    items.iter().map(|i| map_key(i, key).map(Some)).collect()
}

fn scalar_keys<'a>(items: &[Ov<'a>]) -> Vec<OrdKey<'a>> {
    items.iter().map(Ov::scalar).collect()
}

/// First index of every key in an order list (`index()` lookups).
fn first_index<'a>(order: &[OrdKey<'a>]) -> BTreeMap<OrdKey<'a>, usize> {
    let mut idx = BTreeMap::new();
    for (i, k) in order.iter().enumerate() {
        idx.entry(*k).or_insert(i);
    }
    idx
}

fn ord_key<'a>(item: &Ov<'a>, merge_key: &str) -> OrdKey<'a> {
    if merge_key.is_empty() {
        item.scalar()
    } else {
        match item.item_key(merge_key) {
            ItemKey::Key(s) => Some(s),
            _ => None,
        }
    }
}

/// `sliceElementType`: the single JSON type shared by every element.
fn slice_element_type(a: &[Ov<'_>], b: &[Ov<'_>]) -> Result<ValueKind, PatchError> {
    let mut prev: Option<ValueKind> = None;
    for v in a.iter().chain(b) {
        let k = v.kind();
        match prev {
            None if k == ValueKind::Array => return Err(invalid(ERR_LIST_OF_LISTS)),
            None if k != ValueKind::Null => prev = Some(k),
            Some(p) if p == k => {}
            _ => {
                return Err(unknown(format!(
                    "list element types are not identical: [{} {}]",
                    go_v_list(a),
                    go_v_list(b)
                )));
            }
        }
    }
    prev.ok_or_else(|| unknown("no elements in any of the given slices"))
}

/// `normalizeSliceOrder`: stable sort by first index in `order`, with
/// `$patch: delete` items (maps only) moved to the end.
fn normalize_slice_order<'a>(
    items: Vec<Ov<'a>>,
    order: &BTreeMap<OrdKey<'a>, usize>,
    merge_key: &str,
) -> Vec<Ov<'a>> {
    let (mut keep, deletes): (Vec<_>, Vec<_>) = if merge_key.is_empty() {
        (items, Vec::new())
    } else {
        items
            .into_iter()
            .partition(|i| i.directive() != Some(Some(Scalar::Str("delete"))))
    };
    let mut keyed: Vec<(usize, Ov<'a>)> = keep
        .drain(..)
        .map(|i| {
            (
                order
                    .get(&ord_key(&i, merge_key))
                    .copied()
                    .unwrap_or(usize::MAX),
                i,
            )
        })
        .collect();
    keyed.sort_by_key(|(k, _)| *k);
    keep.extend(keyed.into_iter().map(|(_, i)| i));
    keep.extend(deletes);
    keep
}

/// `normalizeElementOrder` + `mergeSortedSlice`.
fn normalize_element_order<'a>(
    patch_items: Vec<Ov<'a>>,
    server_only: Vec<Ov<'a>>,
    patch_order: &[OrdKey<'a>],
    server_order: &[OrdKey<'a>],
    merge_key: &str,
) -> Vec<Ov<'a>> {
    let patch_idx = first_index(patch_order);
    let server_idx = first_index(server_order);
    let right = normalize_slice_order(patch_items, &patch_idx, merge_key);
    let left = normalize_slice_order(server_only, &server_idx, merge_key);
    let pos = |i: &Ov<'a>| server_idx.get(&ord_key(i, merge_key)).copied();
    let mut out = Vec::with_capacity(left.len() + right.len());
    let mut l = left.into_iter().map(|i| (pos(&i), i)).peekable();
    let mut r = right.into_iter().map(|i| (pos(&i), i)).peekable();
    loop {
        let take_left = match (l.peek(), r.peek()) {
            (None, None) => break,
            (Some(_), None) => true,
            (Some((Some(li), _)), Some((Some(ri), _))) => li < ri,
            (None | Some(_), Some(_)) => false,
        };
        let next = if take_left { l.next() } else { r.next() };
        if let Some((_, item)) = next {
            out.push(item);
        }
    }
    out
}

/// Splits `merged` into (present in `by`, server-only) by merge key / value.
fn partition<'a>(
    merged: Vec<Ov<'a>>,
    by: &[OrdKey<'a>],
    merge_key: &str,
) -> Result<(Vec<Ov<'a>>, Vec<Ov<'a>>), PatchError> {
    let set: BTreeSet<OrdKey<'a>> = by.iter().copied().collect();
    let mut in_patch = Vec::with_capacity(merged.len());
    let mut server = Vec::with_capacity(merged.len());
    for item in merged {
        let k = if merge_key.is_empty() {
            item.scalar()
        } else {
            Some(map_key(&item, merge_key)?)
        };
        if set.contains(&k) {
            in_patch.push(item);
        } else {
            server.push(item);
        }
    }
    Ok((in_patch, server))
}

/// `removeDirectives`: drops every map carrying `$patch` (recursively);
/// `None` when `ov` itself is such a map (the caller drops the key / item).
///
/// Arena subtrees without any directive are kept as zero-copy references;
/// only the containers on a path to a directive are expanded.
///
/// `budget` is the nesting depth still available to `ov` in the merged
/// document (the [`depth_within`] accounting); a container reached with no
/// budget left is [`TooDeep`] *before* recursing, so an arbitrarily deep
/// pre-parsed patch cannot exhaust the stack. Directive maps are dropped
/// before the check, exactly as their subtree never reaches the result.
fn remove_directives(ov: Ov<'_>, budget: usize) -> Result<Option<Ov<'_>>, TooDeep> {
    match ov {
        Ov::Ref(v) => Ok(strip_val(v, false, budget)?.resolve(v, false)),
        Ov::Pruned(v) => Ok(strip_val(v, true, budget)?.resolve(v, true)),
        Ov::Obj(m) => {
            if map_position(&m, DIRECTIVE).is_some() {
                return Ok(None);
            }
            let inner = budget.checked_sub(1).ok_or(TooDeep)?;
            let mut out: Map<'_> = Vec::with_capacity(m.len());
            for (k, v) in m {
                if let Some(v) = remove_directives(v, inner)? {
                    out.push((k, v));
                }
            }
            Ok(Some(Ov::Obj(out)))
        }
        Ov::Arr(a) => {
            let inner = budget.checked_sub(1).ok_or(TooDeep)?;
            remove_directives_list(a, inner).map(|a| Some(Ov::Arr(a)))
        }
    }
}

/// [`remove_directives`] over list items that each have `budget` depth left.
fn remove_directives_list(items: Vec<Ov<'_>>, budget: usize) -> Result<Vec<Ov<'_>>, TooDeep> {
    let mut out = Vec::with_capacity(items.len());
    for v in items {
        if let Some(v) = remove_directives(v, budget)? {
            out.push(v);
        }
    }
    Ok(out)
}

/// `discardNullValuesFromPatch` + `removeDirectives` for a value newly
/// written into the live object with `budget` depth left.
fn strip_new(pv: Ov<'_>, budget: usize) -> Result<Option<Ov<'_>>, TooDeep> {
    remove_directives(pv.pruned(), budget)
}

/// A value nested deeper than [`PatchLimits::max_depth`] (mapped to
/// [`too_deep`] by the caller, which knows the limit).
#[derive(Clone, Copy, Debug)]
struct TooDeep;

/// Outcome of stripping directives from an arena subtree.
enum Stripped<'a> {
    /// No directive inside: reuse the subtree as is.
    Keep,
    /// The value is a directive map: drop it.
    Drop,
    /// Rebuilt container.
    Changed(Ov<'a>),
}

impl<'a> Stripped<'a> {
    fn resolve(self, v: ValueRef<'a>, pruned: bool) -> Option<Ov<'a>> {
        match self {
            Self::Keep => Some(if pruned { Ov::Pruned(v) } else { Ov::Ref(v) }),
            Self::Drop => None,
            Self::Changed(o) => Some(o),
        }
    }
}

fn strip_val(v: ValueRef<'_>, pruned: bool, budget: usize) -> Result<Stripped<'_>, TooDeep> {
    let live = |c: &ValueRef<'_>| !(pruned && c.is_null());
    match v.kind() {
        ValueKind::Object => {
            if v.field(DIRECTIVE).is_some_and(|d| live(&d)) {
                return Ok(Stripped::Drop);
            }
            let inner = budget.checked_sub(1).ok_or(TooDeep)?;
            let mut out: Map<'_> = Vec::new();
            let mut changed = false;
            for (i, (k, c)) in v.object_entries().filter(|(_, c)| live(c)).enumerate() {
                match strip_val(c, pruned, inner)? {
                    Stripped::Keep if !changed => continue,
                    st => {
                        if !changed {
                            changed = true;
                            out.reserve(v.len());
                            let wrap = |c| if pruned { Ov::Pruned(c) } else { Ov::Ref(c) };
                            out.extend(
                                v.object_entries()
                                    .filter(|(_, c)| live(c))
                                    .take(i)
                                    .map(|(k, c)| (Key::Borrowed(k), wrap(c))),
                            );
                        }
                        if let Some(o) = st.resolve(c, pruned) {
                            out.push((Key::Borrowed(k), o));
                        }
                    }
                }
            }
            Ok(if changed {
                Stripped::Changed(Ov::Obj(out))
            } else {
                Stripped::Keep
            })
        }
        ValueKind::Array => {
            let inner = budget.checked_sub(1).ok_or(TooDeep)?;
            let mut out: Vec<Ov<'_>> = Vec::new();
            let mut changed = false;
            for (i, c) in v.array_iter().enumerate() {
                match strip_val(c, pruned, inner)? {
                    Stripped::Keep if !changed => continue,
                    st => {
                        if !changed {
                            changed = true;
                            out.reserve(v.len());
                            out.extend(
                                v.array_iter()
                                    .take(i)
                                    .map(|c| if pruned { Ov::Pruned(c) } else { Ov::Ref(c) }),
                            );
                        }
                        if let Some(o) = st.resolve(c, pruned) {
                            out.push(o);
                        }
                    }
                }
            }
            Ok(if changed {
                Stripped::Changed(Ov::Arr(out))
            } else {
                Stripped::Keep
            })
        }
        _ => Ok(Stripped::Keep),
    }
}

/// `mergeKeyValueEqual`.
fn merge_key_value_equal(
    left: &Ov<'_>,
    right: &Ov<'_>,
    merge_key: &str,
) -> Result<bool, PatchError> {
    if merge_key.is_empty() {
        return Ok(matches!((left.scalar(), right.scalar()), (Some(a), Some(b)) if a == b));
    }
    Ok(map_key(left, merge_key)? == map_key(right, merge_key)?)
}

/// `validatePatchWithSetOrderList`.
fn validate_set_order(
    patch: &[Ov<'_>],
    order: &[Ov<'_>],
    merge_key: &str,
) -> Result<(), PatchError> {
    if order.is_empty() || patch.is_empty() {
        return Ok(());
    }
    let mut non_delete: Vec<&Ov<'_>> = Vec::with_capacity(patch.len());
    for item in patch {
        if !merge_key.is_empty() {
            if item.kind() != ValueKind::Object {
                return Err(bad_arg_type("map", item.kind()));
            }
            if item.directive() == Some(Some(Scalar::Str("delete"))) {
                continue;
            }
        }
        non_delete.push(item);
    }
    let (mut pi, mut si) = (0usize, 0usize);
    while let (Some(p), Some(o)) = (non_delete.get(pi), order.get(si)) {
        if p.directive().is_some() {
            pi += 1;
            continue;
        }
        if merge_key_value_equal(p, o, merge_key)? {
            pi += 1;
        }
        si += 1;
    }
    if pi < non_delete.len() && si >= order.len() {
        return Err(unknown(format!(
            "The order in patch list:\n{}\n doesn't match {SET_ORDER_PREFIX} list:\n{}\n",
            go_v_list(patch),
            go_v_list(order)
        )));
    }
    Ok(())
}

/// `applyRetainKeysDirective` (`MergeParallelList: true`).
fn apply_retain_keys(original: &mut Map<'_>, patch: &mut Map<'_>) -> Result<(), PatchError> {
    let Some(list) = map_take(patch, RETAIN_KEYS) else {
        return Ok(());
    };
    let Ok(list) = list.into_list() else {
        return Err(bad_request(ERR_RETAIN_KEYS));
    };
    // Go hashes every element into a `map[interface{}]struct{}` (an object /
    // array element panics there): reject containers up front; non-string
    // scalars are kept by Go but can never match a key.
    let mut keep: BTreeSet<&str> = BTreeSet::new();
    for v in &list {
        match v.scalar() {
            Some(Scalar::Str(s)) => {
                keep.insert(s);
            }
            Some(_) => {}
            None => return Err(bad_request(ERR_RETAIN_KEYS)),
        }
    }
    for (k, v) in &*patch {
        if v.is_null() || k.starts_with(DELETE_PRIMITIVE_PREFIX) || k.starts_with(SET_ORDER_PREFIX)
        {
            continue;
        }
        if !keep.contains(k.as_ref()) {
            return Err(bad_request(ERR_RETAIN_KEYS));
        }
    }
    original.retain(|(k, _)| keep.contains(k.as_ref()));
    Ok(())
}

/// `handleDirectiveInMergeMap`.
fn handle_map_directive(mut patch: Map<'_>, pos: usize) -> Result<Map<'_>, PatchError> {
    let directive = patch.get(pos).map(|(_, v)| v.scalar());
    match directive {
        Some(Some(Scalar::Str("replace"))) => {
            patch.swap_remove(pos);
            Ok(patch)
        }
        Some(Some(Scalar::Str("delete"))) => Ok(Vec::new()),
        _ => {
            let d = patch.get(pos).map(|(_, v)| v.clone()).unwrap_or_default();
            Err(bad_patch_type(&d, &Ov::Obj(patch)))
        }
    }
}

/// Live members of a map being merged, indexed once so every patch key is
/// an O(1) lookup on wide maps (removals leave tombstones compacted once).
struct LiveMap<'a> {
    entries: Map<'a>,
    /// Hash index (wide maps only; small maps scan linearly).
    index: Option<HashMap<Key<'a>, usize>>,
    /// Tombstoned positions (index mode only).
    dead: Vec<usize>,
}

/// `live x patch` above which a hash index beats linear scans.
const INDEX_THRESHOLD: usize = 256;

/// Patch width above which the live map is always indexed: every absent
/// patch key is appended, so the live side grows to `live + patch` during the
/// merge and `live x patch` alone (e.g. `0` for `"data": {}`) under-counts
/// the `patch x (live + patch)` linear-scan cost.
const INDEX_PATCH_WIDTH: usize = 16;

impl<'a> LiveMap<'a> {
    fn new(entries: Map<'a>, patch_len: usize) -> Self {
        let wide = patch_len > INDEX_PATCH_WIDTH
            || entries.len().saturating_mul(patch_len) > INDEX_THRESHOLD;
        let index = wide.then(|| {
            entries
                .iter()
                .enumerate()
                .map(|(i, (k, _))| (k.clone(), i))
                .collect()
        });
        Self {
            entries,
            index,
            dead: Vec::new(),
        }
    }

    fn find(&self, key: &str) -> Option<usize> {
        match &self.index {
            Some(ix) => ix.get(key).copied(),
            None => map_position(&self.entries, key),
        }
    }

    fn get_mut(&mut self, pos: usize) -> Option<&mut Ov<'a>> {
        self.entries.get_mut(pos).map(|(_, v)| v)
    }

    fn remove(&mut self, key: &str) {
        match &mut self.index {
            Some(ix) => {
                if let Some(pos) = ix.remove(key) {
                    self.dead.push(pos);
                }
            }
            None => {
                map_take(&mut self.entries, key);
            }
        }
    }

    /// Inserts a key known to be absent.
    fn insert(&mut self, key: Key<'a>, v: Ov<'a>) {
        if let Some(ix) = &mut self.index {
            ix.insert(key.clone(), self.entries.len());
        }
        self.entries.push((key, v));
    }

    fn into_map(self) -> Map<'a> {
        if self.dead.is_empty() {
            return self.entries;
        }
        let mut dead = self.dead;
        dead.sort_unstable();
        self.entries
            .into_iter()
            .enumerate()
            .filter(|(i, _)| dead.binary_search(i).is_err())
            .map(|(_, e)| e)
            .collect()
    }
}

impl Ctx {
    /// [`strip_new`] mapping [`TooDeep`] to the depth-limit error.
    fn strip_new<'a>(&self, pv: Ov<'a>, budget: usize) -> Result<Option<Ov<'a>>, PatchError> {
        strip_new(pv, budget).map_err(|TooDeep| too_deep(self.max_depth))
    }

    /// `mergeMap`.
    fn merge_map<'a>(
        &self,
        mut original: Map<'a>,
        mut patch: Map<'a>,
        ty: Ty,
        depth: usize,
    ) -> Result<Map<'a>, PatchError> {
        if depth > self.max_depth {
            return Err(unknown(format!(
                "strategic merge patch exceeds maximum depth {}",
                self.max_depth
            )));
        }
        if let Some(pos) = map_position(&patch, DIRECTIVE) {
            return handle_map_directive(patch, pos);
        }
        apply_retain_keys(&mut original, &mut patch)?;
        self.merge_set_element_order(&mut original, &mut patch, ty, depth)?;
        patch.sort_by(|a, b| a.0.cmp(&b.0));
        let mut live = LiveMap::new(original, patch.len());
        for (k, pv) in patch {
            self.merge_entry(&mut live, k, pv, ty, depth)?;
        }
        Ok(live.into_map())
    }

    /// One iteration of `mergeMap`'s patch loop.
    fn merge_entry<'a>(
        &self,
        original: &mut LiveMap<'a>,
        k: Key<'a>,
        pv: Ov<'a>,
        ty: Ty,
        depth: usize,
    ) -> Result<(), PatchError> {
        let is_delete_list = k.starts_with(DELETE_PRIMITIVE_PREFIX);
        let key = if is_delete_list {
            extract_key(&k, DELETE_PRIMITIVE_PREFIX, ERR_PRIMITIVE_LIST)?
        } else {
            k
        };
        if pv.is_null() {
            original.remove(&key);
            return Ok(());
        }
        // A member of this level-`depth` map sits at level `depth + 1`.
        let budget = self.max_depth.saturating_sub(depth + 1);
        let Some(pos) = original.find(&key) else {
            if !is_delete_list {
                if let Some(v) = self.strip_new(pv, budget)? {
                    original.insert(key, v);
                }
            }
            return Ok(());
        };
        let Some(slot) = original.get_mut(pos) else {
            return Ok(());
        };
        if slot.kind() != pv.kind() {
            if !is_delete_list {
                match self.strip_new(pv, budget)? {
                    Some(v) => *slot = v,
                    None => original.remove(&key),
                }
            }
            return Ok(());
        }
        let cur = std::mem::take(slot);
        *slot = match pv.kind() {
            ValueKind::Object => {
                let (sub, meta) = lookup_struct(self.reg, ty, &key)?;
                if meta.is_replace() {
                    pv
                } else {
                    let (Ok(o), Ok(p)) = (cur.into_map(), pv.into_map()) else {
                        return Err(bad_arg_type("map", ValueKind::Object));
                    };
                    Ov::Obj(self.merge_map(o, p, sub, depth + 1)?)
                }
            }
            ValueKind::Array => {
                let (sub, meta) = lookup_slice(self.reg, ty, &key)?;
                Ov::Arr(self.merge_slice_handler(cur, pv, sub, meta, is_delete_list, depth + 1)?)
            }
            _ => pv,
        };
        Ok(())
    }

    /// `mergeSliceHandler`.
    fn merge_slice_handler<'a>(
        &self,
        original: Ov<'a>,
        patch: Ov<'a>,
        elem: Ty,
        meta: PatchMeta,
        is_delete_list: bool,
        depth: usize,
    ) -> Result<Vec<Ov<'a>>, PatchError> {
        let o = original
            .into_list()
            .map_err(|o| bad_arg_type("slice", o.kind()))?;
        let p = patch
            .into_list()
            .map_err(|p| bad_arg_type("slice", p.kind()))?;
        if meta.is_merge() || is_delete_list {
            self.merge_slice(o, p, elem, meta.merge_key, is_delete_list, depth)
        } else {
            Ok(p)
        }
    }

    /// `mergeSlice`.
    fn merge_slice<'a>(
        &self,
        original: Vec<Ov<'a>>,
        patch: Vec<Ov<'a>>,
        elem: Ty,
        merge_key: &'static str,
        is_delete_list: bool,
        depth: usize,
    ) -> Result<Vec<Ov<'a>>, PatchError> {
        if original.is_empty() && patch.is_empty() {
            return Ok(original);
        }
        let kind = slice_element_type(&original, &patch)?;
        if kind != ValueKind::Object {
            let patch_keys = scalar_keys(&patch);
            if is_delete_list {
                let del: BTreeSet<OrdKey<'a>> = patch_keys.into_iter().collect();
                return Ok(original
                    .into_iter()
                    .filter(|i| !del.contains(&i.scalar()))
                    .collect());
            }
            if !merge_key.is_empty() {
                return Err(bad_arg_type("map", kind));
            }
            let server_keys = scalar_keys(&original);
            let mut seen = BTreeSet::new();
            let merged: Vec<Ov<'a>> = original
                .into_iter()
                .chain(patch)
                .filter(|i| seen.insert(i.scalar()))
                .collect();
            let (p, s) = partition(merged, &patch_keys, "")?;
            return Ok(normalize_element_order(p, s, &patch_keys, &server_keys, ""));
        }
        if merge_key.is_empty() {
            return Err(unknown(format!(
                "cannot merge lists without merge key for {}",
                elem.kind_name()
            )));
        }
        let (original, patch) = special_elements(original, patch, merge_key)?;
        let patch_keys = map_keys(&patch, merge_key)?;
        let server_keys = map_keys(&original, merge_key)?;
        let merged = self.merge_by_key(original, patch, &patch_keys, &server_keys, elem, depth)?;
        let (p, s) = partition(merged, &patch_keys, merge_key)?;
        Ok(normalize_element_order(
            p,
            s,
            &patch_keys,
            &server_keys,
            merge_key,
        ))
    }

    /// `mergeSliceWithoutSpecialElements`.
    fn merge_by_key<'a>(
        &self,
        mut original: Vec<Ov<'a>>,
        patch: Vec<Ov<'a>>,
        patch_keys: &[OrdKey<'a>],
        server_keys: &[OrdKey<'a>],
        elem: Ty,
        depth: usize,
    ) -> Result<Vec<Ov<'a>>, PatchError> {
        let mut index = first_index(server_keys);
        for (item, key) in patch.into_iter().zip(patch_keys) {
            match index.get(key).copied() {
                Some(i) => {
                    let Some(slot) = original.get_mut(i) else {
                        continue;
                    };
                    let cur = std::mem::take(slot);
                    let (Ok(o), Ok(p)) = (cur.into_map(), item.into_map()) else {
                        return Err(bad_arg_type("map", ValueKind::Object));
                    };
                    *slot = Ov::Obj(self.merge_map(o, p, elem, depth + 1)?);
                }
                None => {
                    index.insert(*key, original.len());
                    original.push(item);
                }
            }
        }
        Ok(original)
    }

    /// `mergePatchIntoOriginal`: every `$setElementOrder/<f>` directive.
    fn merge_set_element_order<'a>(
        &self,
        original: &mut Map<'a>,
        patch: &mut Map<'a>,
        ty: Ty,
        depth: usize,
    ) -> Result<(), PatchError> {
        let mut keys: Vec<Key<'a>> = patch
            .iter()
            .filter(|(k, _)| k.starts_with(SET_ORDER_PREFIX))
            .map(|(k, _)| k.clone())
            .collect();
        keys.sort();
        for key in keys {
            let Some(order) = map_take(patch, &key) else {
                continue;
            };
            let order = order
                .into_list()
                .map_err(|o| bad_arg_type("slice", o.kind()))?;
            let field = extract_key(&key, SET_ORDER_PREFIX, ERR_SET_ORDER)?;
            let orig = take_list(original, &field)?;
            let pl = take_list(patch, &field)?;
            let (elem, meta) = lookup_slice(self.reg, ty, &field)?;
            if meta.merge_key.is_empty()
                && order
                    .iter()
                    .any(|o| matches!(o.kind(), ValueKind::Object | ValueKind::Array))
            {
                return Err(bad_request(ERR_SET_ORDER));
            }
            validate_set_order(pl.as_deref().unwrap_or_default(), &order, meta.merge_key)?;
            let kind = slice_element_type(
                orig.as_deref().unwrap_or_default(),
                pl.as_deref().unwrap_or_default(),
            );
            let server_keys = match orig.as_deref() {
                Some(o) => ord_keys(o, meta.merge_key),
                None => Ok(Vec::new()),
            };
            let merged = match (orig, pl) {
                (Some(o), None) => o,
                // Items of the level-`depth + 1` list sit at `depth + 2`.
                (None, Some(p)) => {
                    remove_directives_list(p, self.max_depth.saturating_sub(depth + 2))
                        .map_err(|TooDeep| too_deep(self.max_depth))?
                }
                (Some(o), Some(p)) => {
                    self.merge_slice_handler(Ov::Arr(o), Ov::Arr(p), elem, meta, false, depth + 1)?
                }
                (None, None) => continue,
            };
            let order_keys = if meta.merge_key.is_empty() {
                scalar_keys(&order)
            } else {
                map_keys(&order, meta.merge_key)?
            };
            let (p, s) = partition(merged, &order_keys, meta.merge_key)?;
            kind?;
            let server_keys = server_keys?;
            original.push((
                field,
                Ov::Arr(normalize_element_order(
                    p,
                    s,
                    &order_keys,
                    &server_keys,
                    meta.merge_key,
                )),
            ));
        }
        Ok(())
    }
}

fn ord_keys<'a>(items: &[Ov<'a>], merge_key: &str) -> Result<Vec<OrdKey<'a>>, PatchError> {
    if merge_key.is_empty() {
        Ok(scalar_keys(items))
    } else {
        map_keys(items, merge_key)
    }
}

/// Removes list member `key` from `m` (`Err` if present but not a list).
fn take_list<'a>(m: &mut Map<'a>, key: &str) -> Result<Option<Vec<Ov<'a>>>, PatchError> {
    match map_take(m, key) {
        None => Ok(None),
        Some(v) => v
            .into_list()
            .map(Some)
            .map_err(|v| bad_arg_type("slice", v.kind())),
    }
}

/// `mergeSliceWithSpecialElements`: applies `$patch` list items.
fn special_elements<'a>(
    mut original: Vec<Ov<'a>>,
    patch: Vec<Ov<'a>>,
    merge_key: &str,
) -> Result<(Vec<Ov<'a>>, Vec<Ov<'a>>), PatchError> {
    let mut plain = Vec::with_capacity(patch.len());
    let mut replace = false;
    let mut deletes: BTreeSet<Scalar<'a>> = BTreeSet::new();
    for item in patch {
        let Some(d) = item.field(DIRECTIVE).map(View::to_ov) else {
            plain.push(item);
            continue;
        };
        match d.scalar() {
            Some(Scalar::Str("delete")) => match item.item_key(merge_key) {
                ItemKey::Key(k) => {
                    deletes.insert(k);
                }
                ItemKey::Uncomparable => return Err(uncomparable()),
                ItemKey::Missing | ItemKey::NotMap(_) => {
                    return Err(no_merge_key(&item, merge_key));
                }
            },
            Some(Scalar::Str("replace")) => replace = true,
            Some(Scalar::Str("merge")) => {
                return Err(unknown(
                    "merging lists cannot yet be specified in the patch",
                ));
            }
            _ => return Err(bad_patch_type(&d, &item)),
        }
    }
    if !deletes.is_empty() {
        original
            .retain(|i| !matches!(i.item_key(merge_key), ItemKey::Key(k) if deletes.contains(&k)));
    }
    if replace {
        return Ok((plain, Vec::new()));
    }
    Ok((original, plain))
}
