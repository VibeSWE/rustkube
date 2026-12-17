//! RFC 6902 JSON Patch (`add`, `remove`, `replace`, `move`, `copy`,
//! `test`; RFC 6901 pointers with `~0` / `~1` escapes and `-` append) used by
//! mutating webhooks and `JSONPatch` mutations, plus the schema-directed
//! apply-configuration merge of `ApplyConfiguration` mutations.
//!
//! A patch is applied atomically: any failing operation leaves the target
//! untouched. Patch size is bounded by [`MAX_PATCH_OPERATIONS`], and the
//! cumulative bytes a patch may materialize (the initial document plus
//! every value an `add` / `replace` / `copy` inserts) by
//! [`MAX_PATCH_OUTPUT_BYTES`], with documents never nested deeper than
//! [`MAX_PATCH_DEPTH`]: both are checked **before** any value is cloned, so
//! a chain of small `copy` operations (each doubling the document) is
//! refused without ever materializing the blow-up.
//!
//! `ApplyConfiguration` merges follow structured-merge semantics directed by
//! a [`MergeSchema`]: maps merge recursively, associative lists
//! (`x-kubernetes-list-type: map` / built-in strategic merge keys such as
//! `containers[name]`, `volumeMounts[mountPath]`) merge item by item on
//! their keys, sets union, and atomic lists / maps / scalars are replaced.
//! Container and Service `ports` are keyed by the composite
//! `(containerPort | port, protocol)` with an omitted `protocol` defaulting
//! to `TCP` (upstream `listMapKeys`), so `53/TCP` and `53/UDP` coexist.

use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher, RandomState};
use std::sync::LazyLock;

use serde_json::{Map, Value};

/// Upper bound on operations in one patch (defensive: a webhook response
/// is already size-capped by the transport).
pub const MAX_PATCH_OPERATIONS: usize = 10_000;
/// Upper bound on the bytes one patch application may materialize: the
/// (approximate serialized) size of the initial document plus every value
/// inserted by `add`, `replace` and `copy`.
pub const MAX_PATCH_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum JSON nesting depth of a patched document.
pub const MAX_PATCH_DEPTH: usize = 64;

/// RFC 6901 token unescaping: `~1` → `/`, `~0` → `~`; any other `~`
/// sequence (`~2`, a trailing `~`) is invalid.
fn unescape(token: &str) -> Result<String, String> {
    if !token.contains('~') {
        return Ok(token.to_owned());
    }
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        if c != '~' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('0') => out.push('~'),
            Some('1') => out.push('/'),
            _ => {
                return Err(format!(
                    "invalid JSON pointer token {token:?}: '~' must be followed by '0' or '1'"
                ));
            }
        }
    }
    Ok(out)
}

fn parse_pointer(path: &str) -> Result<Vec<String>, String> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Err(format!(
            "invalid JSON pointer {path:?}: must start with '/'"
        ));
    };
    rest.split('/').map(unescape).collect()
}

fn array_index(token: &str, len: usize, allow_end: bool) -> Result<usize, String> {
    if allow_end && token == "-" {
        return Ok(len);
    }
    let valid = !token.is_empty()
        && token.bytes().all(|b| b.is_ascii_digit())
        && (token == "0" || !token.starts_with('0'));
    let idx: usize = if valid {
        token
            .parse()
            .map_err(|_e| format!("invalid array index {token:?}"))?
    } else {
        return Err(format!("invalid array index {token:?}"));
    };
    let max = if allow_end {
        len
    } else {
        len.saturating_sub(1)
    };
    if idx > max || (!allow_end && len == 0) {
        return Err(format!("array index {idx} out of bounds"));
    }
    Ok(idx)
}

fn resolve_mut<'a>(doc: &'a mut Value, tokens: &[String]) -> Result<&'a mut Value, String> {
    let mut cur = doc;
    for t in tokens {
        cur = match cur {
            Value::Object(m) => m
                .get_mut(t)
                .ok_or_else(|| format!("path segment {t:?} not found"))?,
            Value::Array(a) => {
                let i = array_index(t, a.len(), false)?;
                a.get_mut(i)
                    .ok_or_else(|| format!("array index {i} out of bounds"))?
            }
            _ => return Err(format!("path segment {t:?} traverses a scalar")),
        };
    }
    Ok(cur)
}

fn get_ref<'a>(doc: &'a Value, path: &str) -> Result<(&'a Value, usize), String> {
    let tokens = parse_pointer(path)?;
    let mut cur = doc;
    for t in &tokens {
        cur = match cur {
            Value::Object(m) => m.get(t).ok_or_else(|| format!("path {path:?} not found"))?,
            Value::Array(a) => {
                let i = array_index(t, a.len(), false)?;
                a.get(i).ok_or_else(|| format!("path {path:?} not found"))?
            }
            _ => return Err(format!("path {path:?} not found")),
        };
    }
    Ok((cur, tokens.len()))
}

fn split_last(tokens: &[String]) -> Result<(&[String], &String), String> {
    tokens
        .split_last()
        .map(|(last, parent)| (parent, last))
        .ok_or_else(|| "operation on the document root is not supported".to_owned())
}

fn add(doc: &mut Value, tokens: &[String], path: &str, value: Value) -> Result<(), String> {
    if tokens.is_empty() {
        *doc = value;
        return Ok(());
    }
    let (parent, last) = split_last(tokens)?;
    match resolve_mut(doc, parent)? {
        Value::Object(m) => {
            m.insert(last.clone(), value);
            Ok(())
        }
        Value::Array(a) => {
            let i = array_index(last, a.len(), true)?;
            a.insert(i, value);
            Ok(())
        }
        _ => Err(format!("add: parent of {path:?} is not a container")),
    }
}

fn remove(doc: &mut Value, path: &str) -> Result<Value, String> {
    let tokens = parse_pointer(path)?;
    let (parent, last) = split_last(&tokens)?;
    match resolve_mut(doc, parent)? {
        Value::Object(m) => m
            .remove(last)
            .ok_or_else(|| format!("remove: path {path:?} not found")),
        Value::Array(a) => {
            let i = array_index(last, a.len(), false)?;
            Ok(a.remove(i))
        }
        _ => Err(format!("remove: path {path:?} not found")),
    }
}

fn replace(doc: &mut Value, tokens: &[String], value: Value) -> Result<(), String> {
    let target = resolve_mut(doc, tokens).map_err(|e| format!("replace: {e}"))?;
    *target = value;
    Ok(())
}

fn field<'a>(op: &'a Map<String, Value>, name: &str) -> Result<&'a str, String> {
    op.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("patch operation is missing string field {name:?}"))
}

/// Approximate serialized size and nesting depth of `v`, walked with an
/// early exit: `Err` as soon as the size exceeds `budget` or the depth (on
/// top of `base_depth` enclosing levels) exceeds [`MAX_PATCH_DEPTH`] —
/// never more than `budget` bytes of work, and never a clone.
fn measure(v: &Value, budget: usize, base_depth: usize) -> Result<usize, String> {
    fn walk(v: &Value, depth: usize, used: &mut usize, budget: usize) -> Result<(), String> {
        if depth > MAX_PATCH_DEPTH {
            return Err(format!(
                "JSON patch result exceeds the maximum nesting depth of {MAX_PATCH_DEPTH}"
            ));
        }
        let own = match v {
            Value::Null | Value::Bool(_) => 5,
            Value::Number(_) => 8,
            Value::String(s) => s.len() + 2,
            Value::Array(a) => 2 + a.len(),
            Value::Object(m) => 2 + m.keys().map(|k| k.len() + 4).sum::<usize>(),
        };
        *used = used.saturating_add(own);
        if *used > budget {
            return Err(format!(
                "JSON patch result exceeds {MAX_PATCH_OUTPUT_BYTES} bytes"
            ));
        }
        match v {
            Value::Array(a) => a.iter().try_for_each(|x| walk(x, depth + 1, used, budget)),
            Value::Object(m) => m
                .values()
                .try_for_each(|x| walk(x, depth + 1, used, budget)),
            _ => Ok(()),
        }
    }
    let mut used = 0;
    walk(v, base_depth, &mut used, budget)?;
    Ok(used)
}

/// The cumulative output budget of one patch application.
struct Budget {
    used: usize,
}

impl Budget {
    fn remaining(&self) -> usize {
        MAX_PATCH_OUTPUT_BYTES.saturating_sub(self.used)
    }

    /// Charges inserting `v` below `depth` path tokens (checked before any
    /// clone of `v`).
    fn charge(&mut self, v: &Value, depth: usize) -> Result<(), String> {
        let n = measure(v, self.remaining(), depth)?;
        self.used = self.used.saturating_add(n);
        Ok(())
    }

    /// Charges inserting `v` at `tokens`: the value plus the destination
    /// object key it materializes (an arbitrarily long `path` key is
    /// otherwise free), checked before any clone of `v`.
    fn charge_at(&mut self, v: &Value, tokens: &[String]) -> Result<(), String> {
        self.charge_bytes(tokens.last().map_or(0, |k| k.len() + 4))?;
        self.charge(v, tokens.len())
    }

    /// Charges `n` raw output bytes (e.g. a materialized object key).
    fn charge_bytes(&mut self, n: usize) -> Result<(), String> {
        self.used = self.used.saturating_add(n);
        if self.used > MAX_PATCH_OUTPUT_BYTES {
            return Err(format!(
                "JSON patch result exceeds {MAX_PATCH_OUTPUT_BYTES} bytes"
            ));
        }
        Ok(())
    }
}

fn apply_op(doc: &mut Value, op: &Value, budget: &mut Budget) -> Result<(), String> {
    let Some(op) = op.as_object() else {
        return Err("patch operation must be an object".to_owned());
    };
    let path = field(op, "path")?;
    let value = || {
        op.get("value")
            .ok_or_else(|| format!("patch operation on {path:?} is missing \"value\""))
    };
    match field(op, "op")? {
        "add" => {
            let tokens = parse_pointer(path)?;
            let v = value()?;
            budget.charge_at(v, &tokens)?;
            add(doc, &tokens, path, v.clone())
        }
        "remove" => remove(doc, path).map(drop),
        "replace" => {
            let tokens = parse_pointer(path)?;
            let v = value()?;
            budget.charge(v, tokens.len())?;
            replace(doc, &tokens, v.clone())
        }
        "move" => {
            let from = field(op, "from")?;
            if path.strip_prefix(from).is_some_and(|r| r.starts_with('/')) {
                return Err(format!("move: {path:?} is a child of {from:?}"));
            }
            let tokens = parse_pointer(path)?;
            let src_key = parse_pointer(from)?.last().map_or(0, String::len);
            // A move never grows the document's values, but may deepen it
            // and rename the moved value: a longer destination key (an
            // arbitrarily long `path` key moved from `/a`) is charged.
            let (src, _) = get_ref(doc, from)?;
            measure(src, MAX_PATCH_OUTPUT_BYTES, tokens.len())?;
            budget.charge_bytes(tokens.last().map_or(0, String::len).saturating_sub(src_key))?;
            let v = remove(doc, from)?;
            add(doc, &tokens, path, v)
        }
        "copy" => {
            let tokens = parse_pointer(path)?;
            let (src, _) = get_ref(doc, field(op, "from")?)?;
            // Bounded BEFORE the clone: a doubling `copy` chain is refused
            // once the cumulative output would exceed the budget.
            budget.charge_at(src, &tokens)?;
            let v = src.clone();
            add(doc, &tokens, path, v)
        }
        "test" => {
            let (cur, _) = get_ref(doc, path)?;
            if cur == value()? {
                Ok(())
            } else {
                Err(format!("test operation on {path:?} failed"))
            }
        }
        other => Err(format!("unsupported patch operation {other:?}")),
    }
}

/// Applies an RFC 6902 patch (a JSON array of operations) to `doc`,
/// atomically and within [`MAX_PATCH_OUTPUT_BYTES`] / [`MAX_PATCH_DEPTH`].
///
/// # Errors
/// A malformed patch, a failing operation, or an exceeded bound (`doc` is
/// then unchanged).
pub fn apply_patch(doc: &mut Value, patch: &Value) -> Result<(), String> {
    *doc = patched(doc, patch)?;
    Ok(())
}

/// `doc` with an RFC 6902 `patch` applied, as a new value: `doc`'s size
/// and depth are checked against [`MAX_PATCH_OUTPUT_BYTES`] /
/// [`MAX_PATCH_DEPTH`] **before** it is cloned (an oversized or
/// over-deep object is refused without ever being copied).
///
/// # Errors
/// As [`apply_patch`].
pub fn patched(doc: &Value, patch: &Value) -> Result<Value, String> {
    let Some(ops) = patch.as_array() else {
        return Err("JSON patch must be an array of operations".to_owned());
    };
    if ops.len() > MAX_PATCH_OPERATIONS {
        return Err(format!(
            "JSON patch has {} operations (limit {MAX_PATCH_OPERATIONS})",
            ops.len()
        ));
    }
    let mut budget = Budget { used: 0 };
    budget.charge(doc, 0)?;
    let mut work = doc.clone();
    for op in ops {
        apply_op(&mut work, op, &mut budget)?;
    }
    Ok(work)
}

// ---------------------------------------------------------------------------
// Apply configurations
// ---------------------------------------------------------------------------

/// Merge semantics of a list, borrowing its associative-list keys from
/// the schema (never cloning them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListType<'a> {
    /// Replaced as a whole (`x-kubernetes-list-type: atomic`, the default).
    Atomic,
    /// Union of scalar items (`x-kubernetes-list-type: set`).
    Set,
    /// Associative list keyed by these item fields
    /// (`x-kubernetes-list-type: map` + `x-kubernetes-list-map-keys`).
    Map(ListMapKeys<'a>),
}

/// The key fields of an associative list, borrowed in place: a built-in
/// table or a CRD schema's `x-kubernetes-list-map-keys` array (whose
/// non-string entries are skipped). Resolving a list's keys never clones
/// a key string; a merge debits one work step per entry
/// ([`ListMapKeys::entry_count`]) before iterating them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListMapKeys<'a> {
    /// A built-in strategic-merge key table.
    Static(&'static [&'static str]),
    /// A schema's `x-kubernetes-list-map-keys` entries.
    Borrowed(&'a [Value]),
}

impl<'a> ListMapKeys<'a> {
    /// The number of entries (string or not): an upper bound on the key
    /// fields, and the work of iterating them.
    #[must_use]
    pub const fn entry_count(self) -> usize {
        match self {
            Self::Static(k) => k.len(),
            Self::Borrowed(k) => k.len(),
        }
    }

    /// The key field names, borrowed (non-string entries skipped). Each
    /// call walks every entry: a merge resolves a list's keys once (see
    /// [`KeyField`]), never per item.
    pub fn iter(self) -> impl Iterator<Item = &'a str> {
        let (fixed, schema): (&'a [&'a str], &'a [Value]) = match self {
            Self::Static(k) => (k, &[]),
            Self::Borrowed(k) => (&[], k),
        };
        fixed.iter().copied().chain(
            schema
                .iter()
                .inspect(|_| note_key_entry_scanned())
                .filter_map(Value::as_str),
        )
    }

    /// Whether no entry names a key field.
    #[must_use]
    pub fn has_no_fields(self) -> bool {
        self.iter().next().is_none()
    }
}

/// Counts one schema key entry scanned by [`ListMapKeys::iter`] on this
/// thread (test instrumentation proving a merge resolves keys once per
/// list).
#[cfg(test)]
fn note_key_entry_scanned() {
    tests::KEY_ENTRIES_SCANNED.with(|c| c.set(c.get() + 1));
}

/// A no-op outside tests.
#[cfg(not(test))]
#[inline]
const fn note_key_entry_scanned() {}

/// Where the merge semantics of an apply configuration come from.
///
/// Paths are the object field names from the document root, list items
/// elided (`["spec", "containers", "env"]` is the `env` list of every
/// container).
pub trait MergeSchema {
    /// The semantics of the list at `path`, its associative-list keys
    /// borrowed from the schema (see [`ListMapKeys`]).
    fn list_type(&self, path: &[&str]) -> ListType<'_>;

    /// Whether the map at `path` is atomic (`x-kubernetes-map-type:
    /// atomic`: replaced, never merged).
    fn map_atomic(&self, path: &[&str]) -> bool {
        let _unused = path;
        false
    }

    /// The default of the associative-list key field `key` of the list at
    /// `path` when an item omits it (`None` = no default: `null`),
    /// **borrowed** from the schema: resolving a default never clones it
    /// (only materializing it into an item does, charged first).
    fn key_default(&self, path: &[&str], key: &str) -> Option<&Value> {
        let _unused = (path, key);
        None
    }
}

/// The `TCP` default of a port's `protocol`, shared by every merge.
static TCP: LazyLock<Value> = LazyLock::new(|| Value::from("TCP"));

/// `protocol` of a container / Service port defaults to `TCP`.
fn port_protocol_default(path: &[&str], key: &str) -> Option<&'static Value> {
    (key == "protocol" && path.last() == Some(&"ports")).then(|| &*TCP)
}

/// The strategic-merge keys of the built-in API types (upstream
/// `patchMergeKey` / `listType=map` markers) for the lists apply
/// configurations commonly touch.
///
/// Every arm mirrors the generated `SmpMeta` tables of `rk-api-core` /
/// `rk-api-meta` (`// <Type>.<field> merge-key=… keys=[…]`); any other
/// list — e.g. `Container.resizePolicy` (items keyed by `resourceName`, no
/// `name`), `ServiceAccount.imagePullSecrets`, or the string list
/// `ContainerStatus.nodeAllocatableResourceClaimStatuses[].containers` —
/// is atomic. Pod-spec lists (`containers`, `initContainers`,
/// `ephemeralContainers`, `imagePullSecrets`) are keyed only directly
/// under a `spec` (a Pod's or a template's), and container lists only
/// inside such a container. `status.conditions` is keyed by `type`
/// (as for every built-in kind but `Job`, whose atomic `conditions` items
/// all carry their required `type`, so the merge never rejects them).
#[derive(Clone, Copy, Debug, Default)]
pub struct BuiltinMergeSchema;

const fn keys(k: &'static [&'static str]) -> ListType<'static> {
    ListType::Map(ListMapKeys::Static(k))
}

impl MergeSchema for BuiltinMergeSchema {
    fn list_type(&self, path: &[&str]) -> ListType<'_> {
        let Some((last, parent)) = path.split_last() else {
            return ListType::Atomic;
        };
        let in_pod_spec = parent.last() == Some(&"spec");
        let in_container = matches!(
            parent,
            [
                ..,
                "spec",
                "containers" | "initContainers" | "ephemeralContainers"
            ]
        );
        match (*last, parent) {
            ("finalizers", ["metadata"]) => ListType::Set,
            ("ownerReferences", ["metadata"]) => keys(&["uid"]),
            ("containers" | "initContainers" | "ephemeralContainers" | "imagePullSecrets", _)
                if in_pod_spec =>
            {
                keys(&["name"])
            }
            ("env", _) if in_container => keys(&["name"]),
            ("volumeMounts", _) if in_container => keys(&["mountPath"]),
            ("volumeDevices", _) if in_container => keys(&["devicePath"]),
            ("ports", _) if in_container => keys(&["containerPort", "protocol"]),
            ("ports", ["spec"]) => keys(&["port", "protocol"]),
            ("volumes" | "resourceClaims" | "schedulingGates", _) => keys(&["name"]),
            ("hostAliases", _) => keys(&["ip"]),
            ("topologySpreadConstraints", _) => keys(&["topologyKey", "whenUnsatisfiable"]),
            ("conditions", ["status"]) => keys(&["type"]),
            _ => ListType::Atomic,
        }
    }

    fn key_default(&self, path: &[&str], key: &str) -> Option<&Value> {
        port_protocol_default(path, key)
    }
}

/// The merge semantics of a structural OpenAPI v3 schema (a CRD version's
/// `openAPIV3Schema`): `x-kubernetes-list-type` / `x-kubernetes-list-map-keys`
/// / `x-kubernetes-map-type`; `metadata` follows [`BuiltinMergeSchema`].
#[derive(Clone, Copy, Debug)]
pub struct OpenApiMergeSchema<'a>(pub &'a Value);

impl OpenApiMergeSchema<'_> {
    fn resolve(&self, path: &[&str]) -> Option<&Value> {
        let mut cur = self.0;
        for seg in path {
            while cur.get("type").and_then(Value::as_str) == Some("array") {
                cur = cur.get("items")?;
            }
            cur = cur
                .get("properties")
                .and_then(|p| p.get(*seg))
                .or_else(|| cur.get("additionalProperties").filter(|a| a.is_object()))?;
        }
        Some(cur)
    }
}

impl MergeSchema for OpenApiMergeSchema<'_> {
    /// Its `x-kubernetes-list-map-keys` are borrowed from the schema,
    /// never cloned.
    fn list_type(&self, path: &[&str]) -> ListType<'_> {
        if path.first() == Some(&"metadata") {
            return BuiltinMergeSchema.list_type(path);
        }
        let Some(s) = self.resolve(path) else {
            return ListType::Atomic;
        };
        match s.get("x-kubernetes-list-type").and_then(Value::as_str) {
            Some("map") => ListType::Map(ListMapKeys::Borrowed(
                s.get("x-kubernetes-list-map-keys")
                    .and_then(Value::as_array)
                    .map_or(&[][..], Vec::as_slice),
            )),
            Some("set") => ListType::Set,
            _ => ListType::Atomic,
        }
    }

    fn map_atomic(&self, path: &[&str]) -> bool {
        path.first() != Some(&"metadata")
            && self
                .resolve(path)
                .and_then(|s| s.get("x-kubernetes-map-type"))
                .and_then(Value::as_str)
                == Some("atomic")
    }

    /// The key field's schema `default`, if any (borrowed, never cloned).
    fn key_default(&self, path: &[&str], key: &str) -> Option<&Value> {
        if path.first() == Some(&"metadata") {
            return BuiltinMergeSchema.key_default(path, key);
        }
        let mut s = self.resolve(path)?;
        while s.get("type").and_then(Value::as_str) == Some("array") {
            s = s.get("items")?;
        }
        s.get("properties")?.get(key)?.get("default")
    }
}

/// Upper bound on the work of one apply-configuration merge, in steps: one
/// per document node visited, per list item indexed or probed, per
/// associative-list key field resolved or looked up, and per candidate key
/// comparison, plus one per node and per 64 string bytes of every key
/// hashed or compared (each debited before that work). A linear merge of
/// a document within [`MAX_PATCH_OUTPUT_BYTES`] (at most ~1 M nodes of >= 4 bytes) fits;
/// a quadratic one (merging `n` distinct items by linear scan,
/// `n (n - 1) / 2` comparisons) or a merge repeating work per duplicate
/// parent is refused after at most this many steps.
pub const MAX_MERGE_WORK: usize = 1 << 20;

#[cold]
#[inline(never)]
fn merge_work_exhausted() -> String {
    format!("apply configuration merge exceeds its work budget of {MAX_MERGE_WORK} steps")
}

#[cold]
#[inline(never)]
fn merge_bytes_exhausted() -> String {
    format!("apply configuration merge result exceeds {MAX_PATCH_OUTPUT_BYTES} bytes")
}

#[cold]
#[inline(never)]
fn merge_depth_exceeded() -> String {
    format!(
        "apply configuration merge: JSON patch result exceeds the maximum nesting depth of \
         {MAX_PATCH_DEPTH}"
    )
}

/// The cumulative budget of one apply-configuration merge, shared by every
/// (sibling or nested) map and list it touches: work steps (see
/// [`MAX_MERGE_WORK`]) and output bytes (the initial document plus every
/// key, value, fresh container, array element separator and materialized
/// key default the merge inserts, counted as [`measure`] counts them, see
/// [`MAX_PATCH_OUTPUT_BYTES`]). Every charge precedes the work or clone
/// it pays for; an exhausted budget fails the whole merge.
#[derive(Debug)]
struct MergeBudget {
    work_remaining: usize,
    bytes_remaining: usize,
}

impl MergeBudget {
    const fn new() -> Self {
        Self {
            work_remaining: MAX_MERGE_WORK,
            bytes_remaining: MAX_PATCH_OUTPUT_BYTES,
        }
    }

    /// Charges `n` work steps.
    fn work(&mut self, n: usize) -> Result<(), String> {
        if let Some(r) = self.work_remaining.checked_sub(n) {
            self.work_remaining = r;
            Ok(())
        } else {
            self.work_remaining = 0;
            Err(merge_work_exhausted())
        }
    }

    /// Charges `n` output bytes.
    fn bytes(&mut self, n: usize) -> Result<(), String> {
        if let Some(r) = self.bytes_remaining.checked_sub(n) {
            self.bytes_remaining = r;
            Ok(())
        } else {
            self.bytes_remaining = 0;
            Err(merge_bytes_exhausted())
        }
    }

    /// Charges materializing `v` at document depth `depth` (the root
    /// being `0`, each object field and array item one level deeper, as
    /// [`measure`] counts) — walked with an early exit, never more than
    /// the remaining bytes of work, before any clone of `v`: a value whose
    /// deepest node would land below [`MAX_PATCH_DEPTH`] is refused.
    fn value_at_depth(&mut self, v: &Value, depth: usize) -> Result<(), String> {
        let n = measure(v, self.bytes_remaining, depth).map_err(|e| {
            if e.contains("depth") {
                merge_depth_exceeded()
            } else {
                merge_bytes_exhausted()
            }
        })?;
        self.bytes(n)
    }

    /// Pays for cloning `v` (at document depth `depth`) and proves it fits
    /// [`MAX_PATCH_DEPTH`] — walked with an early exit, refusing a node
    /// below the limit **before** recursing into it, and debiting one work
    /// step per node and per 64 string bytes (values and object keys)
    /// before visiting it. It charges no bytes: whatever the clone
    /// contributes to the result is charged by the merge that consumes it.
    fn clone_at_depth(&mut self, v: &Value, depth: usize) -> Result<(), String> {
        if depth > MAX_PATCH_DEPTH {
            return Err(merge_depth_exceeded());
        }
        match v {
            Value::String(x) => self.work(1 + x.len() / 64),
            Value::Array(a) => {
                self.work(1)?;
                a.iter().try_for_each(|x| self.clone_at_depth(x, depth + 1))
            }
            Value::Object(m) => {
                self.work(1)?;
                m.iter().try_for_each(|(k, x)| {
                    self.work(k.len() / 64)?;
                    self.clone_at_depth(x, depth + 1)
                })
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => self.work(1),
        }
    }
}

/// One associative-list key field resolved for a whole list merge: its
/// name and its non-null schema default, both borrowed (the schema's
/// `x-kubernetes-list-map-keys` entries are walked — non-string ones
/// skipped — exactly once per list, never per item).
type KeyField<'k, 'v> = (&'k str, Option<&'v Value>);

/// One apply-configuration merge: its schema, its [`MergeBudget`] and the
/// hasher of its list-map / set indexes. It holds no owned schema data:
/// associative-list key defaults are borrowed from the schema per list
/// merge (see [`MergeSchema::key_default`]), so however many distinct
/// paths (say `additionalProperties` siblings) resolve to one list schema,
/// no copy of its defaults is ever retained outside the budgets.
struct Merge<'s> {
    schema: &'s dyn MergeSchema,
    budget: MergeBudget,
    hasher: RandomState,
}

impl<'s> Merge<'s> {
    fn new(schema: &'s dyn MergeSchema, budget: MergeBudget) -> Self {
        Self {
            schema,
            budget,
            hasher: RandomState::new(),
        }
    }

    /// The key fields of the list at `path`, resolved **once** for the
    /// whole list: every raw `keys` entry (string or not) is debited one
    /// work step first, then walked a single time, each string entry
    /// paired with its non-null schema default — names and defaults
    /// borrowed, nothing cloned. Items are then keyed against this slice,
    /// so a long non-string prefix is never re-skipped per item.
    fn resolve_keys<'k>(
        &mut self,
        path: &[String],
        keys: ListMapKeys<'k>,
    ) -> Result<Vec<KeyField<'k, 's>>, String> {
        self.budget.work(keys.entry_count())?;
        let schema = self.schema;
        let view: Vec<&str> = path.iter().map(String::as_str).collect();
        Ok(keys
            .iter()
            .map(|k| (k, schema.key_default(&view, k).filter(|d| !d.is_null())))
            .collect())
    }

    /// The hash of `vals` — each at document depth `depth` — (consistent
    /// with `Value::eq`, see [`hash_value`]), its cost in work steps
    /// having been charged **as it is incurred** (before each node is
    /// visited): the cost is returned so each later comparison against it
    /// is charged too. A node below [`MAX_PATCH_DEPTH`] is refused before
    /// it is recursed into.
    fn hash<'v>(
        &mut self,
        vals: impl IntoIterator<Item = &'v Value>,
        depth: usize,
    ) -> Result<(u64, usize), String> {
        self.budget.work(1)?;
        let mut h = self.hasher.build_hasher();
        let mut cost = 1;
        for v in vals {
            hash_value(v, depth, &mut h, &self.hasher, &mut self.budget, &mut cost)?;
        }
        Ok((h.finish(), cost))
    }
}

/// Debits `n` work steps from `budget` and adds them to `cost`.
fn debit(budget: &mut MergeBudget, cost: &mut usize, n: usize) -> Result<(), String> {
    budget.work(n)?;
    *cost = cost.saturating_add(n);
    Ok(())
}

/// Feeds `v` into `h` consistently with `Value::eq` (equal values hash
/// equally): numbers by a tag of their representation (non-negative
/// integer, negative integer or float — exactly the classes
/// [`serde_json::Number`]'s `eq` distinguishes) and then its own `Hash`
/// (integers at their full 64-bit precision, floats by their bits with
/// `-0.0` folded into `0.0`), and objects independently of key order (a
/// commutative sum of per-entry hashes). The tag is required: `Number`'s
/// `Hash` feeds only the raw 64-bit payload, so `-1` and `u64::MAX` (one
/// bit pattern) would otherwise always collide.
///
/// One work step per node and per 64 string bytes (values and object
/// keys) is debited from `budget` — and added to `cost` — **before** that
/// node is visited, recursed into or its bytes hashed: an exhausted budget
/// stops the traversal at once, however large or deep the rest of `v`.
/// `v` sits at document depth `depth` (each array item and object value
/// one level deeper): a node below [`MAX_PATCH_DEPTH`] is refused before
/// it is visited, so an arbitrarily deep value never drives the recursion
/// past the limit.
fn hash_value<H: Hasher>(
    v: &Value,
    depth: usize,
    h: &mut H,
    s: &RandomState,
    budget: &mut MergeBudget,
    cost: &mut usize,
) -> Result<(), String> {
    if depth > MAX_PATCH_DEPTH {
        return Err(merge_depth_exceeded());
    }
    let own = match v {
        Value::String(x) => 1 + x.len() / 64,
        _ => 1,
    };
    debit(budget, cost, own)?;
    match v {
        Value::Null => h.write_u8(0),
        Value::Bool(b) => {
            h.write_u8(1);
            h.write_u8(u8::from(*b));
        }
        Value::Number(n) => {
            h.write_u8(2);
            // `is_u64` first: every non-negative integer (whether built
            // from a `u64` or an `i64`) is stored as one representation.
            if n.is_u64() {
                0u8.hash(h);
            } else if n.is_i64() {
                1u8.hash(h);
            } else {
                2u8.hash(h);
            }
            n.hash(h);
        }
        Value::String(x) => {
            h.write_u8(3);
            h.write_usize(x.len());
            h.write(x.as_bytes());
        }
        Value::Array(a) => {
            h.write_u8(4);
            h.write_usize(a.len());
            for x in a {
                hash_value(x, depth + 1, h, s, budget, cost)?;
            }
        }
        Value::Object(m) => {
            h.write_u8(5);
            h.write_usize(m.len());
            let mut sum = 0u64;
            for (k, x) in m {
                debit(budget, cost, k.len() / 64)?;
                let mut eh = s.build_hasher();
                eh.write(k.as_bytes());
                eh.write_u8(0xff);
                hash_value(x, depth + 1, &mut eh, s, budget, cost)?;
                sum = sum.wrapping_add(eh.finish());
            }
            h.write_u64(sum);
        }
    }
    Ok(())
}

/// A list-map / set index: the effective key's (randomly seeded,
/// [`hash_value`]) hash to the target positions holding it, ascending.
type Index = HashMap<u64, Vec<usize>, BuildHasherDefault<PassThrough>>;

/// The [`Index`] keys already are seeded hashes: they pass through.
#[derive(Default)]
struct PassThrough(u64);

impl Hasher for PassThrough {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }

    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

/// An associative-list item's effective key (see [`item_key`]).
enum ItemKey<'a> {
    /// The item is not an object.
    NotObject,
    /// A key field is missing (neither supplied non-null nor defaulted).
    Incomplete,
    /// Per key field, its non-null value, else its non-null default.
    Complete(Vec<&'a Value>),
}

/// An associative-list item's effective key: per key field (resolved
/// once per list, see [`KeyField`]), its non-null value, else the field's
/// non-null schema default. One work step is debited **before** each key
/// field lookup, and the first missing field ends the lookup
/// ([`ItemKey::Incomplete`]) without probing the rest.
fn item_key<'a>(
    item: &'a Value,
    keys: &[KeyField<'_, 'a>],
    budget: &mut MergeBudget,
) -> Result<ItemKey<'a>, String> {
    let Some(obj) = item.as_object() else {
        return Ok(ItemKey::NotObject);
    };
    let mut key = Vec::with_capacity(keys.len());
    for &(k, d) in keys {
        budget.work(1)?;
        match obj.get(k).filter(|v| !v.is_null()).or(d) {
            Some(v) => key.push(v),
            None => return Ok(ItemKey::Incomplete),
        }
    }
    Ok(ItemKey::Complete(key))
}

/// `item` with its defaulted key fields materialized: an explicit `null`
/// key always takes its default (a merged `"name": null` must never
/// overwrite the effective key, nor survive to collide after defaulting),
/// and an omitted one does too when `appended` (a new item carries its
/// effective key). Every materialized `key: default` is charged against
/// `budget` **before** anything is cloned: a schema default (say a 64 KiB
/// string) copied into many small appended items cannot amplify the
/// result past [`MAX_PATCH_OUTPUT_BYTES`] (nor, materialized one level
/// below the item, past [`MAX_PATCH_DEPTH`]). The item itself (at
/// document depth `item_depth`) is copied only after
/// [`MergeBudget::clone_at_depth`] has paid for it and proved it fits
/// [`MAX_PATCH_DEPTH`]: a deeply nested item is refused before it is
/// cloned.
fn with_effective_keys<'a>(
    item: &'a Value,
    keys: &[KeyField<'_, '_>],
    appended: bool,
    item_depth: usize,
    budget: &mut MergeBudget,
) -> Result<Cow<'a, Value>, String> {
    let Some(obj) = item.as_object() else {
        return Ok(Cow::Borrowed(item));
    };
    let fill = |k: &str| match obj.get(k) {
        Some(Value::Null) => true,
        None => appended,
        Some(_) => false,
    };
    let mut any = false;
    for &(k, d) in keys {
        if let Some(d) = d.filter(|_| fill(k)) {
            budget.bytes(k.len().saturating_add(4))?;
            budget.value_at_depth(d, item_depth + 1)?;
            any = true;
        }
    }
    if !any {
        return Ok(Cow::Borrowed(item));
    }
    budget.clone_at_depth(item, item_depth)?;
    let mut out = obj.clone();
    for &(k, d) in keys {
        if let Some(d) = d.filter(|_| fill(k)) {
            out.insert(k.to_owned(), d.clone());
        }
    }
    Ok(Cow::Owned(Value::Object(out)))
}

/// Output bytes of a fresh `{}` / `[]` (as [`measure`] counts them).
const CONTAINER_BYTES: usize = 2;
/// Output bytes of each array element's separator (as [`measure`] counts
/// them).
const ELEMENT_BYTES: usize = 1;

/// Merges the associative-list items `src` into `target` on `keys` in
/// `O(target + src)` work: the target items are indexed once by their
/// effective key's hash, each source item probes only its bucket, and
/// every index entry, key field lookup, hashed node, probe and candidate
/// comparison is charged against the merge's shared [`MergeBudget`]. The
/// list sits at document depth `depth`, its items one level deeper.
fn merge_list(
    target: &mut Vec<Value>,
    src: &[Value],
    path: &mut Vec<String>,
    depth: usize,
    cx: &mut Merge<'_>,
    keys: ListMapKeys<'_>,
) -> Result<(), String> {
    if src.is_empty() {
        return Ok(());
    }
    let keys = cx.resolve_keys(path, keys)?;
    // Items sit at `depth + 1`, their key field values at `depth + 2`.
    let mut index = Index::default();
    for (i, t) in target.iter().enumerate() {
        cx.budget.work(1)?;
        // An item missing a key field (or not an object) never matches a
        // (complete) key.
        let ItemKey::Complete(tk) = item_key(t, &keys, &mut cx.budget)? else {
            continue;
        };
        let (h, _) = cx.hash(tk, depth + 2)?;
        index.entry(h).or_default().push(i);
    }
    for item in src {
        cx.budget.work(1)?;
        // A key field is present when the item supplies it (non-null) or
        // the schema defaults it (a defaulted `name` keys the item whether
        // omitted or `null`); any other key field missing leaves the item
        // without its key (a port with only its defaulted `protocol` is
        // keyless).
        let k = match item_key(item, &keys, &mut cx.budget)? {
            ItemKey::Complete(k) => k,
            ItemKey::NotObject => {
                return Err(format!(
                    "{}: associative list items must be objects",
                    path.join(".")
                ));
            }
            ItemKey::Incomplete => {
                return Err(format!(
                    "{}: associative list item is missing its key fields {:?}",
                    path.join("."),
                    keys.iter().map(|&(k, _)| k).collect::<Vec<_>>()
                ));
            }
        };
        let (h, cost) = cx.hash(k.iter().copied(), depth + 2)?;
        // The first target item with an equal effective key (bucket
        // entries ascend, as a linear scan would find them).
        let mut pos = None;
        for &i in index.get(&h).map_or(&[][..], Vec::as_slice) {
            cx.budget.work(cost)?;
            let Some(t) = target.get(i) else { continue };
            let cand = item_key(t, &keys, &mut cx.budget)?;
            if matches!(cand, ItemKey::Complete(tk) if tk == k) {
                pos = Some(i);
                break;
            }
        }
        let item = with_effective_keys(item, &keys, pos.is_none(), depth + 1, &mut cx.budget)?;
        match pos.and_then(|i| target.get_mut(i)) {
            Some(existing) => merge_at(existing, &item, path, depth + 1, cx)?,
            None => {
                // A new item merges into `{}`: its nested associative lists
                // are validated exactly like those of an existing item. Its
                // separator and braces are charged before it is created.
                cx.budget.bytes(ELEMENT_BYTES + CONTAINER_BYTES)?;
                let mut fresh = Value::Object(Map::new());
                merge_at(&mut fresh, &item, path, depth + 1, cx)?;
                index.entry(h).or_default().push(target.len());
                target.push(fresh);
            }
        }
    }
    Ok(())
}

/// Unions the set items `src` into `target` in `O(target + src)` work
/// (hash-indexed like [`merge_list`], every probe and comparison charged,
/// every appended item and its separator charged before it is cloned, at
/// its document depth `depth + 1`; every item is hashed at that depth, a
/// node below [`MAX_PATCH_DEPTH`] refused before it is hashed).
fn merge_set(
    target: &mut Vec<Value>,
    src: &[Value],
    depth: usize,
    cx: &mut Merge<'_>,
) -> Result<(), String> {
    if src.is_empty() {
        return Ok(());
    }
    let mut index = Index::default();
    for (i, t) in target.iter().enumerate() {
        cx.budget.work(1)?;
        let (h, _) = cx.hash([t], depth + 1)?;
        index.entry(h).or_default().push(i);
    }
    for v in src {
        cx.budget.work(1)?;
        let (h, cost) = cx.hash([v], depth + 1)?;
        let bucket = index.entry(h).or_default();
        let mut found = false;
        for &i in bucket.iter() {
            cx.budget.work(cost)?;
            if target.get(i) == Some(v) {
                found = true;
                break;
            }
        }
        if !found {
            cx.budget.bytes(ELEMENT_BYTES)?;
            cx.budget.value_at_depth(v, depth + 1)?;
            bucket.push(target.len());
            target.push(v.clone());
        }
    }
    Ok(())
}

/// Merges `config` into `doc` at `path`.
///
/// Every byte the result gains is charged before it is created, exactly
/// as [`measure`] counts it: each inserted key and value, each fresh
/// `{}` / `[]` container, each appended array element's separator. Bytes
/// a merge overwrites are never refunded, so a merge that succeeds always
/// leaves `measure(doc) <= MAX_PATCH_OUTPUT_BYTES` (the initial `doc`
/// being charged in full first).
///
/// `doc` sits at document depth `depth` (the root `0`, each object field
/// and array item one level deeper, exactly as [`measure`] counts): no
/// node is ever merged, inserted or cloned below [`MAX_PATCH_DEPTH`]
/// (checked before descending, and atomic subtrees measured from their
/// destination depth), so a merge that succeeds always leaves a document
/// [`measure`] accepts — a later merge never fails on its depth.
fn merge_at(
    doc: &mut Value,
    config: &Value,
    path: &mut Vec<String>,
    depth: usize,
    cx: &mut Merge<'_>,
) -> Result<(), String> {
    if depth > MAX_PATCH_DEPTH {
        return Err(merge_depth_exceeded());
    }
    cx.budget.work(1)?;
    let schema = cx.schema;
    let (atomic_map, list_type) = {
        let view: Vec<&str> = path.iter().map(String::as_str).collect();
        let list_type = if config.is_array() {
            // One step for the schema lookup, then one per associative
            // key entry — debited before the (borrowed, never cloned) keys
            // are iterated, even for an empty source list.
            cx.budget.work(1)?;
            match schema.list_type(&view) {
                ListType::Map(keys) => {
                    cx.budget.work(keys.entry_count())?;
                    if keys.has_no_fields() {
                        ListType::Atomic
                    } else {
                        ListType::Map(keys)
                    }
                }
                lt => lt,
            }
        } else {
            ListType::Atomic
        };
        (config.is_object() && schema.map_atomic(&view), list_type)
    };
    match (doc, config) {
        (Value::Object(target), Value::Object(src)) if !atomic_map => {
            for (k, v) in src {
                // Every field lands one level deeper: refused before it is
                // inserted.
                if depth >= MAX_PATCH_DEPTH {
                    return Err(merge_depth_exceeded());
                }
                cx.budget.bytes(k.len().saturating_add(4))?;
                path.push(k.clone());
                let r = if v.is_null() {
                    cx.budget.value_at_depth(v, depth + 1).map(|()| {
                        target.insert(k.clone(), Value::Null);
                    })
                } else {
                    // An absent field merges into `null`, i.e. into an
                    // empty value of the config's kind (below).
                    let slot = target.entry(k.clone()).or_insert(Value::Null);
                    merge_at(slot, v, path, depth + 1, cx)
                };
                path.pop();
                r?;
            }
            Ok(())
        }
        (Value::Array(target), Value::Array(src)) => match list_type {
            ListType::Map(keys) => merge_list(target, src, path, depth, cx, keys),
            ListType::Set => merge_set(target, src, depth, cx),
            ListType::Atomic => {
                cx.budget.value_at_depth(config, depth)?;
                target.clone_from(src);
                Ok(())
            }
        },
        // An absent / `null` / differently-typed target merges into an
        // empty map or (associative / set) list, its braces charged first:
        // a newly inserted subtree is validated and normalized exactly
        // like a merge into `{}` / `[]` (associative list keys checked,
        // duplicate keys merged, defaulted keys materialized), never
        // cloned around the schema.
        (target, Value::Object(_)) if !atomic_map => {
            cx.budget.bytes(CONTAINER_BYTES)?;
            *target = Value::Object(Map::new());
            merge_at(target, config, path, depth, cx)
        }
        (target, Value::Array(_)) if list_type != ListType::Atomic => {
            cx.budget.bytes(CONTAINER_BYTES)?;
            *target = Value::Array(Vec::new());
            merge_at(target, config, path, depth, cx)
        }
        // A scalar, an atomic map or an atomic list: charged whole
        // (braces included) before it is cloned.
        (target, src) => {
            cx.budget.value_at_depth(src, depth)?;
            target.clone_from(src);
            Ok(())
        }
    }
}

/// Merges an apply configuration into `doc` under `schema`: maps merge
/// recursively, associative lists merge item by item on their keys (adding
/// one named `initContainer` keeps the existing ones), sets union, atomic
/// lists / maps and scalars are replaced.
///
/// The whole merge shares one budget: at most [`MAX_MERGE_WORK`] steps
/// (list-map and set matching is hash-indexed, linear in the list sizes),
/// and at most [`MAX_PATCH_OUTPUT_BYTES`] for `doc` plus everything the
/// merge inserts (materialized key defaults included), each charged
/// before it is cloned.
///
/// # Errors
/// An associative-list item that is not an object or lacks its keys, or
/// an exhausted merge budget (`doc` may then be partially merged: callers
/// merge into a copy).
pub fn merge_apply_with(
    doc: &mut Value,
    config: &Value,
    schema: &dyn MergeSchema,
) -> Result<(), String> {
    let mut budget = MergeBudget::new();
    budget.value_at_depth(doc, 0)?;
    let mut cx = Merge::new(schema, budget);
    merge_at(doc, config, &mut Vec::new(), 0, &mut cx)
}

/// [`merge_apply_with`] under the built-in strategic merge keys.
///
/// # Errors
/// As [`merge_apply_with`].
pub fn merge_apply(doc: &mut Value, config: &Value) -> Result<(), String> {
    merge_apply_with(doc, config, &BuiltinMergeSchema)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use serde_json::json;

    use super::*;

    thread_local! {
        /// Schema key entries scanned by [`ListMapKeys::iter`] on this
        /// thread (see [`note_key_entry_scanned`]).
        pub(super) static KEY_ENTRIES_SCANNED: Cell<usize> = const { Cell::new(0) };
    }

    #[test]
    fn rfc6902_operations() {
        let mut d = json!({"a": {"b": [1, 2]}, "c~/d": 1});
        apply_patch(
            &mut d,
            &json!([
                {"op": "add", "path": "/a/b/-", "value": 3},
                {"op": "add", "path": "/a/b/0", "value": 0},
                {"op": "replace", "path": "/c~0~1d", "value": 2},
                {"op": "copy", "from": "/a/b", "path": "/e"},
                {"op": "move", "from": "/e", "path": "/f"},
                {"op": "remove", "path": "/a/b/1"},
                {"op": "test", "path": "/f/3", "value": 3},
            ]),
        )
        .unwrap();
        assert_eq!(
            d,
            json!({"a": {"b": [0, 2, 3]}, "c~/d": 2, "f": [0, 1, 2, 3]})
        );
    }

    #[test]
    fn failing_patches_are_atomic() {
        let orig = json!({"a": 1});
        for bad in [
            json!([{"op": "add", "path": "/b", "value": 1}, {"op": "remove", "path": "/zz"}]),
            json!([{"op": "replace", "path": "/zz", "value": 1}]),
            json!([{"op": "test", "path": "/a", "value": 2}]),
            json!([{"op": "add", "path": "a", "value": 2}]),
            json!([{"op": "frobnicate", "path": "/a"}]),
            json!([{"op": "add", "path": "/a/0", "value": 2}]),
            json!({"op": "add"}),
            json!([{"op": "move", "from": "/a", "path": "/a/b"}]),
        ] {
            let mut d = orig.clone();
            assert!(apply_patch(&mut d, &bad).is_err(), "{bad}");
            assert_eq!(d, orig);
        }
        let mut arr = json!({"l": [1]});
        assert!(
            apply_patch(
                &mut arr,
                &json!([{"op": "add", "path": "/l/01", "value": 0}])
            )
            .is_err()
        );
        assert!(
            apply_patch(
                &mut arr,
                &json!([{"op": "add", "path": "/l/2", "value": 0}])
            )
            .is_err()
        );
    }

    #[test]
    fn rfc6901_escapes_are_strict() {
        let mut d = json!({"a~b": 1, "a/b": 2});
        for bad in ["/a~2b", "/a~", "/~x", "/a~~0"] {
            let e =
                apply_patch(&mut d, &json!([{"op": "add", "path": bad, "value": 1}])).unwrap_err();
            assert!(
                e.contains("'~' must be followed by '0' or '1'"),
                "{bad}: {e}"
            );
        }
        apply_patch(
            &mut d,
            &json!([{"op": "replace", "path": "/a~0b", "value": 3},
                    {"op": "replace", "path": "/a~1b", "value": 4}]),
        )
        .unwrap();
        assert_eq!(d, json!({"a~b": 3, "a/b": 4}));
    }

    #[test]
    fn doubling_copy_bomb_is_refused_before_cloning() {
        // Each `copy` doubles the document: 40 doublings of a 1 KiB string
        // would be ~1 TiB; the cumulative budget stops it at 4 MiB.
        let mut ops = vec![json!({"op": "add", "path": "/x", "value": {"s": "a".repeat(1024)}})];
        for i in 0..40 {
            ops.push(json!({"op": "copy", "from": "/x", "path": format!("/x/c{i}")}));
        }
        let mut d = json!({});
        let e = apply_patch(&mut d, &Value::Array(ops)).unwrap_err();
        assert!(e.contains("exceeds"), "{e}");
        assert_eq!(d, json!({}), "atomic: nothing applied");

        // Deep nesting is refused too.
        let mut deep = json!(1);
        for _ in 0..MAX_PATCH_DEPTH {
            deep = json!({"d": deep});
        }
        let mut d = json!({});
        let e =
            apply_patch(&mut d, &json!([{"op": "add", "path": "/x", "value": deep}])).unwrap_err();
        assert!(e.contains("depth"), "{e}");
    }

    #[test]
    fn apply_configuration_merge() {
        let mut d = json!({"metadata": {"labels": {"a": "1"}, "name": "x",
                                        "finalizers": ["f1"]},
                           "spec": {"l": [1, 2]}});
        merge_apply(
            &mut d,
            &json!({"metadata": {"labels": {"b": "2"}, "finalizers": ["f2", "f1"]},
                    "spec": {"l": [3]}}),
        )
        .unwrap();
        assert_eq!(
            d,
            json!({"metadata": {"labels": {"a": "1", "b": "2"}, "name": "x",
                                "finalizers": ["f1", "f2"]},
                   "spec": {"l": [3]}})
        );
    }

    /// The upstream `MutatingAdmissionPolicy` sidecar example: adding one
    /// named init container keeps the existing ones, and a container is
    /// merged (not replaced) by name.
    #[test]
    fn sidecar_init_container_merges_by_name() {
        let mut pod = json!({"spec": {
            "initContainers": [{"name": "init-db", "image": "busybox"}],
            "containers": [{"name": "app", "image": "app:v1",
                            "env": [{"name": "A", "value": "1"}]}]}});
        merge_apply(
            &mut pod,
            &json!({"spec": {
                "initContainers": [{"name": "mesh-proxy", "image": "mesh/proxy:v1.0.0",
                                    "args": ["proxy", "sidecar"], "restartPolicy": "Always"}],
                "containers": [{"name": "app", "env": [{"name": "B", "value": "2"}]}]}}),
        )
        .unwrap();
        assert_eq!(
            pod["spec"]["initContainers"],
            json!([{"name": "init-db", "image": "busybox"},
                   {"name": "mesh-proxy", "image": "mesh/proxy:v1.0.0",
                    "args": ["proxy", "sidecar"], "restartPolicy": "Always"}])
        );
        assert_eq!(
            pod["spec"]["containers"],
            json!([{"name": "app", "image": "app:v1",
                    "env": [{"name": "A", "value": "1"}, {"name": "B", "value": "2"}]}])
        );
        // An item without its key is refused.
        let e =
            merge_apply(&mut pod, &json!({"spec": {"containers": [{"image": "x"}]}})).unwrap_err();
        assert!(e.contains("missing its key"), "{e}");
    }

    /// R3 P1-5: container and Service ports merge on the composite
    /// `(port, protocol)` key (omitted `protocol` = `TCP`): adding UDP 53
    /// keeps TCP 53, and re-stating TCP 53 without a protocol merges into it.
    #[test]
    fn ports_merge_on_port_and_protocol() {
        let mut pod = json!({"spec": {"containers": [{"name": "dns", "ports": [
            {"containerPort": 53, "name": "dns-tcp"}]}]}});
        merge_apply(
            &mut pod,
            &json!({"spec": {"containers": [{"name": "dns", "ports": [
                {"containerPort": 53, "protocol": "UDP", "name": "dns-udp"},
                {"containerPort": 53, "hostPort": 5353}]}]}}),
        )
        .unwrap();
        assert_eq!(
            pod["spec"]["containers"][0]["ports"],
            json!([{"containerPort": 53, "name": "dns-tcp", "hostPort": 5353},
                   {"containerPort": 53, "protocol": "UDP", "name": "dns-udp"}])
        );
        let mut svc = json!({"spec": {"ports": [
            {"port": 53, "protocol": "TCP", "name": "dns-tcp"}]}});
        merge_apply(
            &mut svc,
            &json!({"spec": {"ports": [{"port": 53, "protocol": "UDP", "name": "dns-udp"}]}}),
        )
        .unwrap();
        assert_eq!(
            svc["spec"]["ports"],
            json!([{"port": 53, "protocol": "TCP", "name": "dns-tcp"},
                   {"port": 53, "protocol": "UDP", "name": "dns-udp"}])
        );
        // A port item with only the defaulted key is still keyless.
        let e =
            merge_apply(&mut svc, &json!({"spec": {"ports": [{"protocol": "UDP"}]}})).unwrap_err();
        assert!(e.contains("missing its key"), "{e}");
    }

    /// R3 P2: the destination object key an `add` / `copy` materializes is
    /// charged to the output budget (a huge key with a tiny value is
    /// refused before insertion).
    #[test]
    fn destination_keys_are_charged() {
        let key = "k".repeat(MAX_PATCH_OUTPUT_BYTES);
        let mut d = json!({});
        let e = apply_patch(
            &mut d,
            &json!([{"op": "add", "path": format!("/{key}"), "value": 1}]),
        )
        .unwrap_err();
        assert!(e.contains("exceeds"), "{e}");
        assert_eq!(d, json!({}));
        let e = apply_patch(
            &mut json!({"a": 1}),
            &json!([{"op": "copy", "from": "/a", "path": format!("/{key}")}]),
        )
        .unwrap_err();
        assert!(e.contains("exceeds"), "{e}");
    }

    /// R4 P2: a `move` to a longer destination key charges the key growth
    /// (a huge renamed key is refused before anything is applied); a
    /// same-length rename is free.
    #[test]
    fn move_charges_destination_key_growth() {
        let key = "k".repeat(MAX_PATCH_OUTPUT_BYTES + 2);
        let orig = json!({"a": 1});
        let mut d = orig.clone();
        let e = apply_patch(
            &mut d,
            &json!([{"op": "move", "from": "/a", "path": format!("/{key}")}]),
        )
        .unwrap_err();
        assert!(e.contains("exceeds"), "{e}");
        assert_eq!(d, orig, "atomic: nothing applied");
        // Moving a value under its own (long) key elsewhere grows nothing.
        let long = "x".repeat(MAX_PATCH_OUTPUT_BYTES / 2);
        let mut d = json!({"src": {}, "dst": {}});
        apply_patch(
            &mut d,
            &json!([{"op": "add", "path": format!("/src/{long}"), "value": 1},
                    {"op": "move", "from": format!("/src/{long}"), "path": format!("/dst/{long}")}]),
        )
        .unwrap();
        assert_eq!(d["dst"][&long], 1);
        let mut d = json!({"a": 1});
        apply_patch(&mut d, &json!([{"op": "move", "from": "/a", "path": "/b"}])).unwrap();
        assert_eq!(d, json!({"b": 1}));
    }

    /// R4 P1-5: a CRD list map keyed by a `name` with a schema default
    /// merges whether `name` is supplied explicitly or defaulted (never
    /// "missing its key"); the omitted key merges into the defaulted item.
    #[test]
    fn defaulted_list_map_key_is_present() {
        let schema = json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
            "listeners": {"type": "array", "x-kubernetes-list-type": "map",
                          "x-kubernetes-list-map-keys": ["name"],
                          "items": {"type": "object", "properties": {
                              "name": {"type": "string", "default": "default"},
                              "port": {"type": "integer"}}}}}}}});
        let s = OpenApiMergeSchema(&schema);
        let mut d = json!({"spec": {"listeners": [{"name": "default", "port": 80},
                                                  {"name": "admin", "port": 9000}]}});
        // Explicit `name`.
        merge_apply_with(
            &mut d,
            &json!({"spec": {"listeners": [{"name": "admin", "tls": true},
                                           {"name": "metrics", "port": 9090}]}}),
            &s,
        )
        .unwrap();
        // Omitted (defaulted) `name`: merges into the `default` item.
        merge_apply_with(
            &mut d,
            &json!({"spec": {"listeners": [{"port": 8080}]}}),
            &s,
        )
        .unwrap();
        assert_eq!(
            d["spec"]["listeners"],
            json!([{"name": "default", "port": 8080},
                   {"name": "admin", "port": 9000, "tls": true},
                   {"name": "metrics", "port": 9090}])
        );
        // An undefaulted key field is still required.
        let mut keyed = json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
            "l": {"type": "array", "x-kubernetes-list-type": "map",
                  "x-kubernetes-list-map-keys": ["name"], "items": {"type": "object"}}}}}});
        let e = merge_apply_with(
            &mut json!({"spec": {"l": []}}),
            &json!({"spec": {"l": [{"port": 1}]}}),
            &OpenApiMergeSchema(&keyed),
        )
        .unwrap_err();
        assert!(e.contains("missing its key"), "{e}");
        keyed["properties"]["spec"]["properties"]["l"]["x-kubernetes-list-map-keys"] =
            json!(["name", "zone"]);
        let e = merge_apply_with(
            &mut json!({"spec": {"l": []}}),
            &json!({"spec": {"l": [{"name": "a"}]}}),
            &OpenApiMergeSchema(&keyed),
        )
        .unwrap_err();
        assert!(
            e.contains("missing its key"),
            "a partial key is keyless: {e}"
        );
    }

    /// A CRD schema with `spec.l` (list map on an undefaulted `name`, its
    /// items carrying a nested list map `sub` on `id`) and `spec.d` (list
    /// map on a `name` defaulting to `"default"`), both optional.
    fn r5_schema() -> Value {
        json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
            "l": {"type": "array", "x-kubernetes-list-type": "map",
                  "x-kubernetes-list-map-keys": ["name"],
                  "items": {"type": "object", "properties": {
                      "name": {"type": "string"},
                      "sub": {"type": "array", "x-kubernetes-list-type": "map",
                              "x-kubernetes-list-map-keys": ["id"],
                              "items": {"type": "object"}}}}},
            "d": {"type": "array", "x-kubernetes-list-type": "map",
                  "x-kubernetes-list-map-keys": ["name"],
                  "items": {"type": "object", "properties": {
                      "name": {"type": "string", "default": "default"},
                      "val": {"type": "string"}}}}}}}})
    }

    /// R4 P1-1: an absent (or `null`) associative list, top-level or under
    /// an absent parent, and the nested lists of a newly appended item are
    /// merged into `[]`, never cloned around the key check; a field that is
    /// absent merges exactly like one that is `[]`.
    #[test]
    fn absent_list_map_fields_validate_keys() {
        let schema = r5_schema();
        let s = OpenApiMergeSchema(&schema);
        for (doc, cfg) in [
            // Absent parent object.
            (json!({}), json!({"spec": {"l": [{"v": 1}]}})),
            // Absent list under a present parent.
            (json!({"spec": {}}), json!({"spec": {"l": [{"v": 1}]}})),
            // `null` list.
            (
                json!({"spec": {"l": null}}),
                json!({"spec": {"l": [{"v": 1}]}}),
            ),
            // A keyless item nested in a newly inserted list's item.
            (
                json!({}),
                json!({"spec": {"l": [{"name": "a", "sub": [{"v": 1}]}]}}),
            ),
            // A keyless item nested in a newly appended item.
            (
                json!({"spec": {"l": [{"name": "a"}]}}),
                json!({"spec": {"l": [{"name": "b", "sub": [{"v": 1}]}]}}),
            ),
            // A keyless item in an absent nested list of an existing item.
            (
                json!({"spec": {"l": [{"name": "a"}]}}),
                json!({"spec": {"l": [{"name": "a", "sub": [{"v": 1}]}]}}),
            ),
            // Non-object items.
            (json!({}), json!({"spec": {"l": [1]}})),
        ] {
            // Callers merge into a copy (a failed `ApplyConfiguration`
            // leaves the object as it was, whatever the failure policy).
            let mut next = doc.clone();
            let e = merge_apply_with(&mut next, &cfg, &s).unwrap_err();
            assert!(
                e.contains("missing its key") || e.contains("must be objects"),
                "{doc} <- {cfg}: {e}"
            );
        }
        // Duplicate keys within a newly inserted list merge in order, the
        // same as merging into an empty list; a valid nested list too.
        let cfg = json!({"spec": {"l": [{"name": "a", "x": 1, "sub": [{"id": 1}]},
                                        {"name": "a", "y": 2, "sub": [{"id": 1, "z": 3}]}]}});
        let mut absent = json!({});
        merge_apply_with(&mut absent, &cfg, &s).unwrap();
        let mut empty = json!({"spec": {"l": []}});
        merge_apply_with(&mut empty, &cfg, &s).unwrap();
        assert_eq!(absent, empty);
        assert_eq!(
            absent,
            json!({"spec": {"l": [{"name": "a", "x": 1, "y": 2, "sub": [{"id": 1, "z": 3}]}]}})
        );
    }

    /// R4 P1-1 / P1-2: an absent list map receiving items whose defaulted
    /// key is omitted or explicitly `null` succeeds and materializes the
    /// effective key (both items key to `"default"` and merge).
    #[test]
    fn absent_list_map_materializes_defaulted_keys() {
        let schema = r5_schema();
        let s = OpenApiMergeSchema(&schema);
        for cfg in [
            json!({"spec": {"d": [{"val": "x"}]}}),
            json!({"spec": {"d": [{"name": null, "val": "x"}]}}),
            json!({"spec": {"d": [{"name": null, "val": "w"}, {"val": "x"}]}}),
        ] {
            let mut d = json!({});
            merge_apply_with(&mut d, &cfg, &s).unwrap();
            assert_eq!(
                d,
                json!({"spec": {"d": [{"name": "default", "val": "x"}]}}),
                "{cfg}"
            );
        }
    }

    /// R4 P1-2: an explicit `null` on a defaulted key resolves to the
    /// default and merges into the existing `"default"` item (never a
    /// second item that collides after defaulting), keeping the key; an
    /// existing item relying on the default matches too.
    #[test]
    fn null_defaulted_key_merges_into_default_item() {
        let schema = r5_schema();
        let s = OpenApiMergeSchema(&schema);
        let mut d = json!({"spec": {"d": [{"name": "default", "val": "old"},
                                          {"name": "b", "val": "b"}]}});
        merge_apply_with(
            &mut d,
            &json!({"spec": {"d": [{"name": null, "val": "new"}]}}),
            &s,
        )
        .unwrap();
        assert_eq!(
            d,
            json!({"spec": {"d": [{"name": "default", "val": "new"},
                                  {"name": "b", "val": "b"}]}})
        );
        let mut d = json!({"spec": {"d": [{"val": "old"}]}});
        merge_apply_with(
            &mut d,
            &json!({"spec": {"d": [{"name": null, "val": "new"}]}}),
            &s,
        )
        .unwrap();
        assert_eq!(
            d,
            json!({"spec": {"d": [{"name": "default", "val": "new"}]}})
        );
    }

    /// R4 P1-2: an explicit `null` on a key WITHOUT a schema default (or
    /// whose default is `null`) is a missing key, into an existing or an
    /// absent list.
    #[test]
    fn null_undefaulted_key_is_missing() {
        let mut schema = r5_schema();
        let s = OpenApiMergeSchema(&schema);
        for doc in [json!({}), json!({"spec": {"l": [{"name": "a"}]}})] {
            let e = merge_apply_with(
                &mut doc.clone(),
                &json!({"spec": {"l": [{"name": null, "v": 1}]}}),
                &s,
            )
            .unwrap_err();
            assert!(e.contains("missing its key"), "{doc}: {e}");
        }
        schema["properties"]["spec"]["properties"]["d"]["items"]["properties"]["name"]["default"] =
            Value::Null;
        let e = merge_apply_with(
            &mut json!({}),
            &json!({"spec": {"d": [{"val": "x"}]}}),
            &OpenApiMergeSchema(&schema),
        )
        .unwrap_err();
        assert!(e.contains("missing its key"), "{e}");
    }

    #[test]
    fn openapi_list_types_direct_the_merge() {
        let schema = json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
            "ports": {"type": "array", "x-kubernetes-list-type": "map",
                      "x-kubernetes-list-map-keys": ["port"],
                      "items": {"type": "object"}},
            "tags": {"type": "array", "x-kubernetes-list-type": "set", "items": {"type": "string"}},
            "args": {"type": "array", "items": {"type": "string"}},
            "sel": {"type": "object", "x-kubernetes-map-type": "atomic"}}}}});
        let mut d = json!({"spec": {"ports": [{"port": 1, "name": "a"}], "tags": ["x"],
                                    "args": ["a"], "sel": {"k": "v"}}});
        merge_apply_with(
            &mut d,
            &json!({"spec": {"ports": [{"port": 1, "proto": "TCP"}, {"port": 2}],
                             "tags": ["y", "x"], "args": ["b"], "sel": {"j": "w"}}}),
            &OpenApiMergeSchema(&schema),
        )
        .unwrap();
        assert_eq!(
            d,
            json!({"spec": {"ports": [{"port": 1, "name": "a", "proto": "TCP"}, {"port": 2}],
                            "tags": ["x", "y"], "args": ["b"], "sel": {"j": "w"}}})
        );
    }

    /// Runs one merge under an explicit budget, returning what is left.
    fn merge_budgeted(
        doc: &mut Value,
        cfg: &Value,
        schema: &dyn MergeSchema,
        work: usize,
        bytes: usize,
    ) -> (Result<(), String>, MergeBudget) {
        let mut cx = Merge::new(
            schema,
            MergeBudget {
                work_remaining: work,
                bytes_remaining: bytes,
            },
        );
        let r = merge_at(doc, cfg, &mut Vec::new(), 0, &mut cx);
        (r, cx.budget)
    }

    /// The work steps a merge uses under the default budget.
    fn work_used(doc: &Value, cfg: &Value) -> usize {
        let (r, left) = merge_budgeted(
            &mut doc.clone(),
            cfg,
            &BuiltinMergeSchema,
            MAX_MERGE_WORK,
            MAX_PATCH_OUTPUT_BYTES,
        );
        r.unwrap();
        MAX_MERGE_WORK - left.work_remaining
    }

    /// R5 P1-1: `Container.resizePolicy` is atomic (its items carry
    /// `resourceName` / `restartPolicy`, never `name`): a mutation setting
    /// it succeeds and replaces the list, in a Pod and a template alike.
    /// `ServiceAccount.imagePullSecrets` is atomic too, while a Pod
    /// spec's stays keyed by `name`.
    #[test]
    fn resize_policy_and_service_account_pull_secrets_are_atomic() {
        let rp = json!([{"resourceName": "cpu", "restartPolicy": "NotRequired"}]);
        let mut pod = json!({"spec": {"containers": [{"name": "app", "image": "a",
            "resizePolicy": [{"resourceName": "memory", "restartPolicy": "RestartContainer"}]}]}});
        merge_apply(
            &mut pod,
            &json!({"spec": {"containers": [{"name": "app", "resizePolicy": rp}]}}),
        )
        .unwrap();
        assert_eq!(pod["spec"]["containers"][0]["resizePolicy"], rp);
        assert_eq!(pod["spec"]["containers"][0]["image"], "a");

        let mut deploy = json!({"spec": {"template": {"spec": {"containers": [{"name": "app"}]}}}});
        merge_apply(
            &mut deploy,
            &json!({"spec": {"template": {"spec": {
                "containers": [{"name": "app", "resizePolicy": rp}],
                "initContainers": [{"name": "init", "resizePolicy": rp}]}}}}),
        )
        .unwrap();
        assert_eq!(
            deploy["spec"]["template"]["spec"]["containers"],
            json!([{"name": "app", "resizePolicy": rp}])
        );
        assert_eq!(
            deploy["spec"]["template"]["spec"]["initContainers"],
            json!([{"name": "init", "resizePolicy": rp}])
        );

        let mut sa = json!({"imagePullSecrets": [{"name": "a"}]});
        merge_apply(&mut sa, &json!({"imagePullSecrets": [{"name": "b"}]})).unwrap();
        assert_eq!(sa["imagePullSecrets"], json!([{"name": "b"}]));
        let mut pod = json!({"spec": {"imagePullSecrets": [{"name": "a"}]}});
        merge_apply(
            &mut pod,
            &json!({"spec": {"imagePullSecrets": [{"name": "b"}]}}),
        )
        .unwrap();
        assert_eq!(
            pod["spec"]["imagePullSecrets"],
            json!([{"name": "a"}, {"name": "b"}])
        );
    }

    fn volumes(prefix: &str, n: usize) -> Value {
        Value::Array(
            (0..n)
                .map(|i| json!({"name": format!("{prefix}{i}"), "emptyDir": {}}))
                .collect(),
        )
    }

    /// R5 P1-2 (a): list-map and set merges are linear (hash-indexed),
    /// and a merge exceeding the work budget fails fast — never the
    /// `n (n - 1) / 2` comparisons of a linear scan.
    #[test]
    fn list_map_and_set_merges_are_linear_and_bounded() {
        let n = 20_000;
        // `n` distinct items into `n` distinct items: ~10 steps per item
        // (a quadratic scan would need 2 * 10^8 comparisons).
        let doc = json!({"spec": {"volumes": volumes("t", n)}});
        let cfg = json!({"spec": {"volumes": volumes("s", n)}});
        let used = work_used(&doc, &cfg);
        assert!(
            used <= 16 * n,
            "list-map merge used {used} steps for {n} items"
        );
        let mut merged = doc;
        merge_apply(&mut merged, &cfg).unwrap();
        assert_eq!(merged["spec"]["volumes"].as_array().unwrap().len(), 2 * n);
        // Re-stating every item matches each existing one (no growth).
        merge_apply(&mut merged, &cfg).unwrap();
        assert_eq!(merged["spec"]["volumes"].as_array().unwrap().len(), 2 * n);

        let set = |p: u64| Value::Array((0..n as u64).map(|i| Value::from(p + i)).collect());
        let doc = json!({"metadata": {"finalizers": set(0)}});
        let cfg = json!({"metadata": {"finalizers": set(n as u64 / 2)}});
        let used = work_used(&doc, &cfg);
        assert!(used <= 16 * n, "set merge used {used} steps for {n} items");

        // Over budget: refused within the budget's steps.
        for cfg in [
            json!({"spec": {"volumes": volumes("s", n)}}),
            json!({"metadata": {"finalizers": set(0)}}),
        ] {
            let start = std::time::Instant::now();
            let (r, left) = merge_budgeted(
                &mut json!({}),
                &cfg,
                &BuiltinMergeSchema,
                n,
                MAX_PATCH_OUTPUT_BYTES,
            );
            let e = r.unwrap_err();
            assert!(e.contains("work budget"), "{e}");
            assert_eq!(left.work_remaining, 0);
            assert!(start.elapsed() < std::time::Duration::from_secs(5));
        }
        // ... and under the real bound: `MAX_MERGE_WORK / 2` distinct set
        // items (3 steps each) exhaust it.
        let big = Value::Array((0..(MAX_MERGE_WORK / 2) as u64).map(Value::from).collect());
        let start = std::time::Instant::now();
        let e = merge_apply(&mut json!({}), &json!({"metadata": {"finalizers": big}})).unwrap_err();
        assert!(e.contains("work budget"), "{e}");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    /// R5 P1-2 (b): one work budget is shared across the whole merge —
    /// sibling lists and the nested lists of different items each fit
    /// alone, but not together.
    #[test]
    fn merge_work_budget_is_shared_across_lists() {
        let gates = Value::Array((0..200).map(|i| json!({"name": format!("g{i}")})).collect());
        let a = json!({"spec": {"volumes": volumes("v", 200)}});
        let b = json!({"spec": {"schedulingGates": gates}});
        let both = json!({"spec": {"volumes": a["spec"]["volumes"],
                                   "schedulingGates": b["spec"]["schedulingGates"]}});
        let env = |c: &str| {
            json!({"name": c, "env": Value::Array(
                (0..200).map(|i| json!({"name": format!("E{i}"), "value": "x"})).collect())})
        };
        let one = json!({"spec": {"containers": [env("c0")]}});
        let two = json!({"spec": {"containers": [env("c0"), env("c1")]}});
        for (parts, whole) in [(&[&a, &b][..], &both), (&[&one][..], &two)] {
            let budget = parts
                .iter()
                .map(|p| work_used(&json!({}), p))
                .max()
                .unwrap();
            for p in parts {
                let (r, _) = merge_budgeted(
                    &mut json!({}),
                    p,
                    &BuiltinMergeSchema,
                    budget,
                    MAX_PATCH_OUTPUT_BYTES,
                );
                r.unwrap();
            }
            let (r, _) = merge_budgeted(
                &mut json!({}),
                whole,
                &BuiltinMergeSchema,
                budget,
                MAX_PATCH_OUTPUT_BYTES,
            );
            let e = r.unwrap_err();
            assert!(e.contains("work budget"), "{whole}: {e}");
        }
    }

    /// A CRD list map keyed by `(name, zone)` whose `zone` defaults to a
    /// 64 KiB string.
    fn big_default_schema() -> Value {
        json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
            "l": {"type": "array", "x-kubernetes-list-type": "map",
                  "x-kubernetes-list-map-keys": ["name", "zone"],
                  "items": {"type": "object", "properties": {
                      "name": {"type": "string"},
                      "zone": {"type": "string", "default": "z".repeat(64 * 1024)}}}}}}}})
    }

    /// R5 P1-3: materializing a large key default into many small appended
    /// items is charged against the merge's byte budget before the default
    /// is cloned: a small config cannot amplify the result past
    /// [`MAX_PATCH_OUTPUT_BYTES`].
    #[test]
    fn materialized_key_defaults_are_charged_before_cloning() {
        let schema = big_default_schema();
        let s = OpenApiMergeSchema(&schema);
        let items = |n: usize| {
            json!({"spec": {"l": Value::Array(
                (0..n).map(|i| json!({"name": format!("i{i}")})).collect())}})
        };
        // A few items materialize their default zone.
        let mut d = json!({});
        merge_apply_with(&mut d, &items(4), &s).unwrap();
        assert_eq!(d["spec"]["l"].as_array().unwrap().len(), 4);
        assert_eq!(d["spec"]["l"][3]["zone"].as_str().unwrap().len(), 64 * 1024);
        // ~1.3 KiB of config asking for 100 x 64 KiB of defaults: refused.
        let cfg = items(100);
        assert!(cfg.to_string().len() < 2048);
        let e = merge_apply_with(&mut json!({}), &cfg, &s).unwrap_err();
        assert!(e.contains("exceeds"), "{e}");
        // The default is charged before it is cloned into the item: with
        // room for the item's fields but not also its materialization, the
        // merge fails before appending anything.
        let mut d = json!({"spec": {"l": []}});
        let (r, _) = merge_budgeted(&mut d, &items(1), &s, MAX_MERGE_WORK, 64 * 1024 + 256);
        let e = r.unwrap_err();
        assert!(e.contains("exceeds"), "{e}");
        assert_eq!(d, json!({"spec": {"l": []}}));
    }

    /// The exact [`measure`] of `v`.
    fn size(v: &Value) -> usize {
        measure(v, usize::MAX, 0).unwrap()
    }

    /// A CRD map `spec.m` whose every value (`additionalProperties`) is a
    /// list map keyed by `(name, zone)`, `zone` defaulting to a 64 KiB
    /// string.
    fn shared_list_schema() -> Value {
        json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
            "m": {"type": "object", "additionalProperties": {
                "type": "array", "x-kubernetes-list-type": "map",
                "x-kubernetes-list-map-keys": ["name", "zone"],
                "items": {"type": "object", "properties": {
                    "name": {"type": "string"},
                    "zone": {"type": "string", "default": "z".repeat(64 * 1024)}}}}}}}}})
    }

    /// R6 P1-1: key defaults are borrowed from the schema, never cloned
    /// into a cross-list cache: thousands of distinct `additionalProperties`
    /// paths sharing one list schema with a large default all resolve the
    /// one default in place (a per-path cache would have retained
    /// 4096 x 64 KiB = 256 MiB of copies outside both budgets), and their
    /// merge completes within (and is charged exactly by) the budgets.
    #[test]
    fn shared_list_schema_defaults_are_borrowed_not_cached() {
        let schema = shared_list_schema();
        let s = OpenApiMergeSchema(&schema);
        let default = schema
            .pointer(
                "/properties/spec/properties/m/additionalProperties/items/properties/zone/default",
            )
            .unwrap();
        for p in ["a", "b", "k4095"] {
            let d = s.key_default(&["spec", "m", p], "zone").unwrap();
            assert!(std::ptr::eq(d, default), "{p}: default must be borrowed");
        }
        let b = BuiltinMergeSchema;
        assert!(std::ptr::eq(
            b.key_default(&["spec", "ports"], "protocol").unwrap(),
            b.key_default(&["spec", "containers", "ports"], "protocol")
                .unwrap(),
        ));

        let n = 4096;
        let m: Map<String, Value> = (0..n)
            .map(|i| (format!("k{i}"), json!([{"name": "a", "zone": "q"}])))
            .collect();
        let cfg = json!({"spec": {"m": m}});
        let mut d = json!({});
        let (r, left) = merge_budgeted(&mut d, &cfg, &s, MAX_MERGE_WORK, MAX_PATCH_OUTPUT_BYTES);
        r.unwrap();
        assert_eq!(d, cfg);
        assert_eq!(
            MAX_PATCH_OUTPUT_BYTES - left.bytes_remaining,
            size(&d) - size(&json!({}))
        );
        // Re-stating every sibling list matches each existing item.
        merge_apply_with(&mut d, &cfg, &s).unwrap();
        assert_eq!(d, cfg);
        // Appended items omitting `zone` still materialize it (charged).
        let mut d = json!({});
        merge_apply_with(&mut d, &json!({"spec": {"m": {"x": [{"name": "a"}]}}}), &s).unwrap();
        assert_eq!(&d["spec"]["m"]["x"][0]["zone"], default);
    }

    /// A [`Hasher`] counting the bytes fed to it.
    #[derive(Default)]
    struct CountingHasher(usize);

    impl Hasher for CountingHasher {
        fn finish(&self) -> u64 {
            0
        }

        fn write(&mut self, bytes: &[u8]) {
            self.0 += bytes.len();
        }
    }

    /// `n` arrays nested around `leaf`.
    fn nested(n: usize, leaf: Value) -> Value {
        (0..n).fold(leaf, |v, _| Value::Array(vec![v]))
    }

    /// R6 P1-2: hashing debits each node's (and each 64-byte chunk's) work
    /// before visiting it, and a key lookup debits each field before
    /// probing it, stopping at the first missing one: a tiny budget aborts
    /// at once, however large, deep or incomplete-keyed the items.
    #[test]
    fn key_lookup_and_hashing_debit_before_traversal() {
        // 10 MiB of strings (17 steps and 1033 hashed bytes each) behind
        // an array node (1 step, 9 bytes): only what was paid is hashed.
        let s = RandomState::new();
        let big = Value::Array((0..10_240).map(|_| Value::from("x".repeat(1024))).collect());
        for steps in [0, 1, 17, 18, 100, 1000] {
            let mut b = MergeBudget {
                work_remaining: steps,
                bytes_remaining: 0,
            };
            let mut h = CountingHasher::default();
            let mut cost = 0;
            let e = hash_value(&big, 0, &mut h, &s, &mut b, &mut cost).unwrap_err();
            assert!(e.contains("work budget"), "{e}");
            assert_eq!(b.work_remaining, 0);
            assert!(cost <= steps, "{cost} > {steps}");
            let paid = if steps == 0 {
                0
            } else {
                9 + (steps - 1) / 17 * 1033
            };
            assert_eq!(h.0, paid, "{steps} steps hashed {} bytes", h.0);
        }
        // Deep values stop at the budget, in the hasher and in a merge.
        let deep = nested(1000, json!("leaf"));
        let mut b = MergeBudget {
            work_remaining: 3,
            bytes_remaining: 0,
        };
        let mut cost = 0;
        hash_value(
            &deep,
            0,
            &mut CountingHasher::default(),
            &s,
            &mut b,
            &mut cost,
        )
        .unwrap_err();
        assert_eq!(cost, 3);
        let cfg = json!({"spec": {"volumes": [{"name": deep}]}});
        let (r, left) = merge_budgeted(&mut json!({}), &cfg, &BuiltinMergeSchema, 20, 1 << 20);
        assert!(r.unwrap_err().contains("work budget"));
        assert_eq!(left.work_remaining, 0);

        // Composite keys: one step per field probed, short-circuiting on
        // the first missing one.
        let keys: Vec<String> = (0..8).map(|i| format!("k{i}")).collect();
        let schema = json!({"type": "object", "properties": {"l": {
            "type": "array", "x-kubernetes-list-type": "map",
            "x-kubernetes-list-map-keys": keys, "items": {"type": "object"}}}});
        let s = OpenApiMergeSchema(&schema);
        let item = |skip: usize, i: usize| {
            Value::Object(
                (0..8)
                    .filter(|&f| f != skip)
                    .map(|f| (format!("k{f}"), json!(i)))
                    .collect(),
            )
        };
        let n = 1000;
        let used = |skip: usize| {
            let mut doc = json!({"l": Value::Array((0..n).map(|i| item(skip, i)).collect())});
            let (r, left) = merge_budgeted(
                &mut doc,
                &json!({"l": [item(usize::MAX, 0)]}),
                &s,
                MAX_MERGE_WORK,
                MAX_PATCH_OUTPUT_BYTES,
            );
            r.unwrap();
            MAX_MERGE_WORK - left.work_remaining
        };
        let (first, last) = (used(0), used(7));
        assert!(
            first < 3 * n,
            "first key missing: {first} steps for {n} items"
        );
        assert!(
            last >= 9 * n,
            "last key missing: {last} steps for {n} items"
        );
        // ... and a tiny budget stops within it.
        let mut doc = json!({"l": Value::Array((0..n).map(|i| item(7, i)).collect())});
        let (r, left) = merge_budgeted(
            &mut doc,
            &json!({"l": [item(usize::MAX, 0)]}),
            &s,
            50,
            MAX_PATCH_OUTPUT_BYTES,
        );
        assert!(r.unwrap_err().contains("work budget"));
        assert_eq!(left.work_remaining, 0);
    }

    /// R6 P1-3: numbers hash at full 64-bit integer precision (distinct
    /// keys beyond `2^53` never share a bucket, so merging them stays
    /// linear), and `-0.0` / `0.0` (equal values) hash identically.
    #[test]
    fn numbers_hash_at_full_precision() {
        let mut cx = Merge::new(&BuiltinMergeSchema, MergeBudget::new());
        let mut h = |v: &Value| cx.hash([v], 0).unwrap().0;
        for (a, b) in [
            (json!(i64::MAX), json!(i64::MAX - 1)),
            (json!(u64::MAX), json!(u64::MAX - 1)),
            (json!(i64::MIN), json!(i64::MIN + 1)),
            (json!(1u64 << 53), json!((1u64 << 53) + 1)),
        ] {
            assert_ne!(a, b);
            assert_ne!(h(&a), h(&b), "{a} / {b}");
        }
        assert_eq!(json!(-0.0), json!(0.0));
        assert_eq!(h(&json!(-0.0)), h(&json!(0.0)));
        assert_eq!(h(&json!(u64::MAX)), h(&json!(u64::MAX)));

        // 2 x 2000 keys within 4096 of `u64::MAX` (a handful of `f64`
        // values): merged in linear work, every key distinct.
        let n = 2_000_u64;
        let ports = |top: u64| {
            Value::Array(
                (0..n)
                    .map(|i| json!({"port": top - i, "protocol": "TCP"}))
                    .collect(),
            )
        };
        let doc = json!({"spec": {"ports": ports(u64::MAX)}});
        let cfg = json!({"spec": {"ports": ports(u64::MAX - n)}});
        let used = work_used(&doc, &cfg);
        let n_usize = usize::try_from(n).unwrap();
        assert!(used <= 32 * n_usize, "list map: {used} steps");
        let mut merged = doc;
        merge_apply(&mut merged, &cfg).unwrap();
        assert_eq!(
            merged["spec"]["ports"].as_array().unwrap().len(),
            2 * n_usize
        );
        let set = |top: u64| Value::Array((0..n).map(|i| json!(top - i)).collect());
        let used = work_used(
            &json!({"metadata": {"finalizers": set(u64::MAX)}}),
            &json!({"metadata": {"finalizers": set(u64::MAX - n)}}),
        );
        assert!(used <= 16 * n_usize, "set: {used} steps");
    }

    /// R6 P1-4: every container, separator and list-map item a merge
    /// creates is charged exactly as [`measure`] counts it, so a merge
    /// adding empty objects / arrays / list-map or set items to a document
    /// a few bytes under [`MAX_PATCH_OUTPUT_BYTES`] either fails or
    /// leaves `measure(doc) <= MAX_PATCH_OUTPUT_BYTES` — never more.
    #[test]
    fn merges_near_the_byte_limit_never_exceed_it() {
        let shapes = [
            (json!({"a": {}, "b": {}, "c": {"d": {}}}), true),
            (json!({"a": [], "b": [[], {}]}), true),
            (
                json!({"metadata": {"finalizers": []},
                       "spec": {"volumes": [], "schedulingGates": []}}),
                true,
            ),
            (
                json!({"spec": {"volumes": [{"name": "a"}, {"name": "b", "emptyDir": {}}]}}),
                true,
            ),
            (json!({"metadata": {"finalizers": ["a", "b", "c"]}}), true),
            // Materialized defaults are charged before cloning, then
            // merged (charged again): over-, never under-charged.
            (
                json!({"spec": {"containers": [
                    {"name": "c", "env": [], "ports": [{"containerPort": 1}]}]}}),
                false,
            ),
        ];
        // `{"pad": "x" * len}` measures `len + 11`.
        let padded = |slack: usize| {
            let doc = json!({"pad": "x".repeat(MAX_PATCH_OUTPUT_BYTES - 11 - slack)});
            assert_eq!(size(&doc), MAX_PATCH_OUTPUT_BYTES - slack);
            doc
        };
        let mut succeeded = 0;
        for (cfg, exact) in &shapes {
            let base = json!({"pad": ""});
            let mut merged = base.clone();
            let (r, left) = merge_budgeted(
                &mut merged,
                cfg,
                &BuiltinMergeSchema,
                MAX_MERGE_WORK,
                MAX_PATCH_OUTPUT_BYTES,
            );
            r.unwrap();
            let charged = MAX_PATCH_OUTPUT_BYTES - left.bytes_remaining;
            let growth = size(&merged) - size(&base);
            assert!(
                charged >= growth,
                "{cfg}: charged {charged} < grew {growth}"
            );
            if *exact {
                assert_eq!(charged, growth, "{cfg}");
            }
            for slack in [
                growth.saturating_sub(2),
                growth - 1,
                growth,
                charged - 1,
                charged,
                charged + 1,
            ] {
                let mut doc = padded(slack);
                match merge_apply(&mut doc, cfg) {
                    Ok(()) => {
                        let got = size(&doc);
                        assert!(
                            got <= MAX_PATCH_OUTPUT_BYTES,
                            "{cfg} with {slack} bytes free: result measures {got}"
                        );
                        assert!(slack >= charged, "{cfg}: {slack} < {charged}");
                        succeeded += 1;
                    }
                    Err(e) => {
                        assert!(e.contains("exceeds"), "{e}");
                        assert!(slack < charged, "{cfg} refused with {slack} free: {e}");
                    }
                }
            }
        }
        assert!(succeeded >= 2 * shapes.len());
    }

    /// R7 P1-1: numbers hash by representation tag first —
    /// `serde_json::Number`'s own `Hash` feeds only the raw 64-bit payload,
    /// so `-1` / `u64::MAX` (one bit pattern) and `0` / `0.0` would always
    /// collide — while equal numbers (`1i64` / `1u64`, `-0.0` / `0.0`)
    /// still hash identically.
    #[test]
    fn numbers_hash_by_representation() {
        let mut cx = Merge::new(&BuiltinMergeSchema, MergeBudget::new());
        let mut h = |v: &Value| cx.hash([v], 0).unwrap().0;
        for (a, b) in [
            (json!(-1i64), json!(u64::MAX)),
            (json!(-2i64), json!(u64::MAX - 1)),
            (json!(i64::MIN), json!(1u64 << 63)),
            (json!(0), json!(0.0)),
            (json!(1.5), json!(1.5_f64.to_bits())),
        ] {
            assert_ne!(a, b);
            assert_ne!(h(&a), h(&b), "{a} / {b}");
        }
        for (a, b) in [
            (json!(1i64), json!(1u64)),
            (json!(i64::MAX), json!((1u64 << 63) - 1)),
            (json!(-0.0), json!(0.0)),
        ] {
            assert_eq!(a, b);
            assert_eq!(h(&a), h(&b), "{a} / {b}");
        }
    }

    /// R7 P1-2: associative-list keys are borrowed from the schema (never
    /// cloned) and every list whose keys are resolved — an empty one
    /// included — debits one step per key entry first: thousands of empty
    /// sibling lists under `additionalProperties` sharing one schema with
    /// many `listMapKeys` exhaust the work budget instead of re-walking
    /// (or, before, re-cloning) every key per list for free.
    #[test]
    fn list_map_keys_are_borrowed_and_charged_per_list() {
        let n_keys = 1000;
        let keys: Vec<String> = (0..n_keys).map(|i| format!("key{i}")).collect();
        let schema = json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
            "m": {"type": "object", "additionalProperties": {
                "type": "array", "x-kubernetes-list-type": "map",
                "x-kubernetes-list-map-keys": keys, "items": {"type": "object"}}}}}}});
        let s = OpenApiMergeSchema(&schema);
        let declared = schema
            .pointer(
                "/properties/spec/properties/m/additionalProperties/x-kubernetes-list-map-keys",
            )
            .and_then(Value::as_array)
            .unwrap()
            .as_slice();
        for p in ["a", "l0", "l4095"] {
            let ListType::Map(k @ ListMapKeys::Borrowed(b)) = s.list_type(&["spec", "m", p]) else {
                panic!("{p}: expected a borrowed list map");
            };
            assert!(std::ptr::eq(b, declared), "{p}: keys must be borrowed");
            assert_eq!(k.entry_count(), n_keys);
            assert!(k.iter().eq(keys.iter().map(String::as_str)));
        }
        assert_eq!(
            BuiltinMergeSchema.list_type(&["spec", "volumes"]),
            ListType::Map(ListMapKeys::Static(&["name"]))
        );

        let lists = |n: usize| {
            json!({"spec": {"m": Value::Object(
                (0..n).map(|i| (format!("l{i}"), json!([]))).collect())}})
        };
        // A few hundred empty lists: each charged per key entry.
        let n = 200;
        let cfg = lists(n);
        let mut d = json!({});
        let (r, left) = merge_budgeted(&mut d, &cfg, &s, MAX_MERGE_WORK, MAX_PATCH_OUTPUT_BYTES);
        r.unwrap();
        assert_eq!(d, cfg);
        let used = MAX_MERGE_WORK - left.work_remaining;
        assert!(used >= n * n_keys, "{used} steps for {n} lists");
        assert!(used <= n * (2 * n_keys + 16), "{used} steps for {n} lists");
        // Thousands of them: refused within the budget, fast.
        let start = std::time::Instant::now();
        let e = merge_apply_with(&mut json!({}), &lists(4096), &s).unwrap_err();
        assert!(e.contains("work budget"), "{e}");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    /// The deepest node of `v` (the root `0`, as [`measure`] counts).
    fn depth_of(v: &Value) -> usize {
        let kids: Box<dyn Iterator<Item = &Value>> = match v {
            Value::Array(a) => Box::new(a.iter()),
            Value::Object(m) => Box::new(m.values()),
            _ => return 0,
        };
        kids.map(|x| 1 + depth_of(x)).max().unwrap_or(0)
    }

    /// `n` single-field objects nested around `leaf`.
    fn objs(n: usize, leaf: Value) -> Value {
        (0..n).fold(leaf, |v, _| json!({"a": v}))
    }

    /// `k` levels of `volumes` list-map items nested in each other.
    fn vols(k: usize) -> Value {
        (0..k).fold(
            json!({"name": "v"}),
            |v, _| json!({"name": "v", "volumes": [v]}),
        )
    }

    /// R7 P1-3: document depth is tracked across recursive merges and
    /// atomic subtrees are measured from their destination depth: a merge
    /// producing a node below [`MAX_PATCH_DEPTH`] — by granular object
    /// recursion, by an atomic subtree (depth 30 at depth 40), or by
    /// nested list-map items — is refused, while a 64-level merge
    /// succeeds and its result is accepted by later merges.
    #[test]
    fn merges_track_document_depth() {
        let cases = [
            // Granular object recursion.
            (objs(64, json!(1)), objs(65, json!(1))),
            (objs(64, json!({})), objs(65, json!({}))),
            (objs(63, json!({"b": null})), objs(64, json!({"b": null}))),
            // An atomic list of depth 30 / 24 at depth 40.
            (
                objs(40, json!([objs(23, json!(1))])),
                objs(40, json!([objs(29, json!(1))])),
            ),
            // Nested associative-list items (each level adds 2).
            (objs(1, vols(31)), vols(32)),
        ];
        for (ok, bad) in &cases {
            assert_eq!(depth_of(ok), MAX_PATCH_DEPTH, "{ok}");
            assert!(depth_of(bad) > MAX_PATCH_DEPTH, "{bad}");
            let mut d = json!({});
            let e = merge_apply(&mut d, bad).unwrap_err();
            assert!(e.contains("nesting depth"), "{e}");

            let mut d = json!({});
            merge_apply(&mut d, ok).unwrap();
            assert_eq!(&d, ok);
            measure(&d, MAX_PATCH_OUTPUT_BYTES, 0).unwrap();
            // Accepted by a subsequent merge (re-stating it matches every
            // existing item), which cannot push it deeper either.
            merge_apply(&mut d, &json!({})).unwrap();
            merge_apply(&mut d, ok).unwrap();
            assert_eq!(&d, ok);
            let e = merge_apply(&mut d.clone(), bad).unwrap_err();
            assert!(e.contains("nesting depth"), "{e}");
        }
        // Deepening an existing 64-level document is refused too.
        let mut d = objs(64, json!(1));
        let e = merge_apply(&mut d, &objs(64, json!({"b": 1}))).unwrap_err();
        assert!(e.contains("nesting depth"), "{e}");
        measure(&objs(64, json!(1)), MAX_PATCH_OUTPUT_BYTES, 0).unwrap();
    }

    /// R8 P1-1: a list's key fields are resolved once — every raw
    /// `x-kubernetes-list-map-keys` entry (a long non-string prefix
    /// included) debited and walked a constant number of times per list,
    /// never once per item — so merging many items is
    /// `O(prefix + items)`, not `O(prefix * items)`.
    #[test]
    fn mixed_type_list_map_keys_resolve_once_per_list() {
        let schema_with = |prefix: usize| {
            let mut keys: Vec<Value> = (0..prefix)
                .map(|i| if i % 2 == 0 { Value::Null } else { json!(i) })
                .collect();
            keys.push(json!("name"));
            json!({"type": "object", "properties": {"l": {
                "type": "array", "x-kubernetes-list-type": "map",
                "x-kubernetes-list-map-keys": keys,
                "items": {"type": "object"}}}})
        };
        let n = 300;
        let items = |from: usize, v: usize| {
            Value::Array(
                (from..from + n)
                    .map(|i| json!({"name": format!("i{i}"), "v": v}))
                    .collect(),
            )
        };
        // Half the source items match existing ones, half are appended.
        let doc = json!({"l": items(0, 1)});
        let cfg = json!({"l": items(n / 2, 2)});
        let run = |prefix: usize| {
            let schema = schema_with(prefix);
            let s = OpenApiMergeSchema(&schema);
            let mut d = doc.clone();
            KEY_ENTRIES_SCANNED.with(|c| c.set(0));
            let (r, left) =
                merge_budgeted(&mut d, &cfg, &s, MAX_MERGE_WORK, MAX_PATCH_OUTPUT_BYTES);
            let scanned = KEY_ENTRIES_SCANNED.with(Cell::get);
            r.unwrap();
            let l = d["l"].as_array().unwrap();
            assert_eq!(l.len(), n + n / 2);
            assert_eq!(l[0], json!({"name": "i0", "v": 1}));
            assert_eq!(l[n / 2], json!({"name": format!("i{}", n / 2), "v": 2}));
            assert_eq!(
                l[n + n / 2 - 1],
                json!({"name": format!("i{}", n + n / 2 - 1), "v": 2})
            );
            (scanned, MAX_MERGE_WORK - left.work_remaining)
        };
        let prefix = 500;
        let (scanned, used) = run(prefix);
        let (scanned0, used0) = run(0);
        // The one list's raw entries are walked a constant number of times
        // (its list-type check and its key resolution), whatever `n`.
        assert!(
            scanned <= 3 * (prefix + 1),
            "{scanned} key entries scanned for a {prefix}-entry prefix and {n}+{n} items"
        );
        assert!(scanned0 <= 3, "{scanned0}");
        // ... and charged (a constant number of times) up front.
        assert!(used >= used0 + 2 * prefix, "{used} vs {used0}");
        assert!(used <= used0 + 4 * prefix, "{used} vs {used0}");
    }

    /// R8 P1-2 (a): a set item nested past [`MAX_PATCH_DEPTH`] is refused
    /// while it is hashed — at its destination depth, before recursing
    /// below the limit — never traversed (nor recursed into) in full.
    #[test]
    fn deep_set_items_are_refused_while_hashing() {
        let s = RandomState::new();
        let deep = nested(1000, json!(1));
        // Directly: at most one step per level up to the limit.
        let mut b = MergeBudget::new();
        let mut cost = 0;
        let e = hash_value(
            &deep,
            0,
            &mut CountingHasher::default(),
            &s,
            &mut b,
            &mut cost,
        )
        .unwrap_err();
        assert!(e.contains("nesting depth"), "{e}");
        assert_eq!(cost, MAX_PATCH_DEPTH + 1);
        let mut cost = 0;
        let e = hash_value(
            &json!(1),
            MAX_PATCH_DEPTH + 1,
            &mut CountingHasher::default(),
            &s,
            &mut b,
            &mut cost,
        )
        .unwrap_err();
        assert!(e.contains("nesting depth"), "{e}");
        assert_eq!(cost, 0);
        hash_value(
            &json!(1),
            MAX_PATCH_DEPTH,
            &mut CountingHasher::default(),
            &s,
            &mut b,
            &mut cost,
        )
        .unwrap();

        // In a set merge (the list at depth 1, its items at depth 2).
        let schema = json!({"type": "object", "properties": {"s": {
            "type": "array", "x-kubernetes-list-type": "set"}}});
        let s = OpenApiMergeSchema(&schema);
        let mut d = json!({"s": ["a"]});
        let cfg = json!({"s": [deep]});
        let (r, left) = merge_budgeted(&mut d, &cfg, &s, MAX_MERGE_WORK, MAX_PATCH_OUTPUT_BYTES);
        let e = r.unwrap_err();
        assert!(e.contains("nesting depth"), "{e}");
        let used = MAX_MERGE_WORK - left.work_remaining;
        assert!(
            used < 2 * MAX_PATCH_DEPTH,
            "{used} steps: hashed past the limit"
        );
        assert_eq!(d, json!({"s": ["a"]}));
    }

    /// R8 P1-2 (b): an associative-list key value nested past
    /// [`MAX_PATCH_DEPTH`] is refused while it is hashed (at its
    /// destination depth, the item's field level), never traversed in full.
    #[test]
    fn deep_list_map_key_values_are_refused_while_hashing() {
        let schema = r5_schema();
        let s = OpenApiMergeSchema(&schema);
        let mut d = json!({"spec": {"l": [{"name": "a"}]}});
        let cfg = json!({"spec": {"l": [{"name": nested(1000, json!(1))}]}});
        let (r, left) = merge_budgeted(&mut d, &cfg, &s, MAX_MERGE_WORK, MAX_PATCH_OUTPUT_BYTES);
        let e = r.unwrap_err();
        assert!(e.contains("nesting depth"), "{e}");
        let used = MAX_MERGE_WORK - left.work_remaining;
        assert!(
            used < 2 * MAX_PATCH_DEPTH,
            "{used} steps: hashed past the limit"
        );
        assert_eq!(d, json!({"spec": {"l": [{"name": "a"}]}}));
    }

    /// R8 P1-2 (c): a list-map item that must be copied to materialize an
    /// omitted defaulted key is proven to fit [`MAX_PATCH_DEPTH`] (and paid
    /// for) **before** it is cloned: a deeply nested one is refused right
    /// after its default is charged — nothing of the item itself is ever
    /// cloned, charged or merged.
    #[test]
    fn deep_defaulted_list_map_items_are_refused_before_cloning() {
        let schema = r5_schema();
        let s = OpenApiMergeSchema(&schema);
        let cfg = json!({"spec": {"d": [{"val": "x", "deep": objs(1000, json!(1))}]}});
        let mut d = json!({"spec": {"d": []}});
        let (r, left) = merge_budgeted(&mut d, &cfg, &s, MAX_MERGE_WORK, MAX_PATCH_OUTPUT_BYTES);
        let e = r.unwrap_err();
        assert!(e.contains("nesting depth"), "{e}");
        assert_eq!(d, json!({"spec": {"d": []}}));
        // Charged: the `spec` / `d` fields and the materialized
        // `"name": "default"` only — no separator, braces or field of the
        // item (whose merge would follow its clone).
        let spent = MAX_PATCH_OUTPUT_BYTES - left.bytes_remaining;
        let expected =
            ("spec".len() + 4) + ("d".len() + 4) + ("name".len() + 4) + size(&json!("default"));
        assert_eq!(spent, expected);
        let used = MAX_MERGE_WORK - left.work_remaining;
        assert!(
            used < 2 * MAX_PATCH_DEPTH,
            "{used} steps: walked past the limit"
        );

        // An item within the limit is still cloned, materialized and merged.
        let ok = json!({"spec": {"d": [{"val": "x", "deep": objs(60, json!(1))}]}});
        let mut d = json!({"spec": {"d": []}});
        merge_apply_with(&mut d, &ok, &s).unwrap();
        assert_eq!(d["spec"]["d"][0]["name"], "default");
        assert_eq!(depth_of(&d), MAX_PATCH_DEPTH);
    }
}
