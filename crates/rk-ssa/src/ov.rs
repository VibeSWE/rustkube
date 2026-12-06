//! Copy-on-write overlay over immutable [`DynDoc`] arenas.
//!
//! Every engine reads the original object and the patch as borrowed
//! [`ValueRef`]s and only *expands* (one level at a time) the containers it
//! actually edits; untouched subtrees stay zero-copy [`Ov::Ref`] leaves until
//! [`finish`] materializes one fresh, compact, unshared [`DynDoc`]. Atomicity is
//! free: inputs are never mutated, so any error simply drops the overlay.

use std::borrow::Cow;

use rk_dyndoc::{DynDoc, DynNode, NodeId, ValueKind, ValueRef};

use crate::error::{PatchError, arena};

/// Object key: borrowed from an input arena, owned only for `~0` / `~1`-unescaped
/// JSON-patch tokens.
pub(crate) type Key<'a> = Cow<'a, str>;

/// Expanded object: unique keys, unordered (the encoder sorts).
pub(crate) type Map<'a> = Vec<(Key<'a>, Ov<'a>)>;

/// One overlay node.
#[derive(Clone, Debug)]
pub(crate) enum Ov<'a> {
    /// Verbatim subtree of an input document.
    Ref(ValueRef<'a>),
    /// Patch subtree with `null` object members dropped recursively
    /// (`discardNullValuesFromPatch` / `pruneNulls`; `null` array elements stay).
    Pruned(ValueRef<'a>),
    /// Expanded array.
    Arr(Vec<Ov<'a>>),
    /// Expanded object.
    Obj(Map<'a>),
}

impl Default for Ov<'_> {
    fn default() -> Self {
        Self::Arr(Vec::new())
    }
}

/// Totally ordered, hashable view of a JSON scalar with Go `==` semantics on
/// `interface{}` (`int64(1) != float64(1)`, `-0.0 == 0.0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Scalar<'a> {
    /// `nil`.
    Null,
    /// `bool`.
    Bool(bool),
    /// `int64`.
    Int(i64),
    /// Integer above `i64::MAX`.
    Uint(u64),
    /// `float64` bit pattern (`-0.0` folded into `0.0`).
    Float(u64),
    /// `string`.
    Str(&'a str),
}

/// Scalar view of `v`; `None` for objects and arrays.
pub(crate) fn scalar_of(v: ValueRef<'_>) -> Option<Scalar<'_>> {
    Some(match v.raw() {
        DynNode::Null => Scalar::Null,
        DynNode::Bool(b) => Scalar::Bool(b),
        DynNode::Int(i) => Scalar::Int(i),
        DynNode::Uint(u) => Scalar::Uint(u),
        DynNode::Float(f) => Scalar::Float(if f.to_bits() << 1 == 0 {
            0
        } else {
            f.to_bits()
        }),
        DynNode::String(_) => Scalar::Str(v.as_str()?),
        DynNode::Array(_) | DynNode::Object(_) => return None,
    })
}

/// Result of reading a merge key (or a primitive list item) from an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ItemKey<'a> {
    /// The item is not an object.
    NotMap(ValueKind),
    /// The object lacks the key.
    Missing,
    /// Scalar key value.
    Key(Scalar<'a>),
    /// Object / array key value (Go panics comparing those).
    Uncomparable,
}

/// Borrowed child of an overlay node.
#[derive(Clone, Copy, Debug)]
pub(crate) enum View<'s, 'a> {
    /// Overlay node.
    Ov(&'s Ov<'a>),
    /// Arena value (`pruned` hides `null` object members).
    Val(ValueRef<'a>, bool),
}

impl<'s, 'a> View<'s, 'a> {
    /// JSON kind.
    pub(crate) fn kind(self) -> ValueKind {
        match self {
            Self::Ov(o) => o.kind(),
            Self::Val(v, _) => v.kind(),
        }
    }

    /// Scalar value (`None` for containers).
    pub(crate) fn scalar(self) -> Option<Scalar<'a>> {
        match self {
            Self::Ov(o) => o.scalar(),
            Self::Val(v, _) => scalar_of(v),
        }
    }

    /// Object member `key`.
    pub(crate) fn field(self, key: &str) -> Option<Self> {
        match self {
            Self::Ov(o) => o.field(key),
            Self::Val(v, pruned) => {
                let c = v.field(key)?;
                if pruned && c.is_null() {
                    None
                } else {
                    Some(Self::Val(c, pruned))
                }
            }
        }
    }

    /// Array element / object member addressed by a JSON-patch token
    /// (`partialDoc.get` / `partialArray.get`, see [`parse_index`]).
    pub(crate) fn child(self, tok: &str) -> Option<Self> {
        match self.kind() {
            ValueKind::Object => self.field(tok),
            ValueKind::Array => {
                let len = match self {
                    Self::Ov(Ov::Arr(a)) => a.len(),
                    Self::Ov(Ov::Ref(v) | Ov::Pruned(v)) => v.len(),
                    Self::Val(v, _) => v.len(),
                    Self::Ov(Ov::Obj(_)) => return None,
                };
                let idx = parse_index(tok, len, false)?;
                match self {
                    Self::Ov(Ov::Arr(a)) => a.get(idx).map(Self::Ov),
                    Self::Ov(Ov::Ref(v)) => v.index(idx).map(|c| Self::Val(c, false)),
                    Self::Ov(Ov::Pruned(v)) => v.index(idx).map(|c| Self::Val(c, true)),
                    Self::Val(v, p) => v.index(idx).map(|c| Self::Val(c, p)),
                    Self::Ov(Ov::Obj(_)) => None,
                }
            }
            _ => None,
        }
    }

    /// Owned overlay copy (O(expanded nodes); arena subtrees stay shared).
    pub(crate) fn to_ov(self) -> Ov<'a> {
        match self {
            Self::Ov(o) => o.clone(),
            Self::Val(v, false) => Ov::Ref(v),
            Self::Val(v, true) => Ov::Pruned(v),
        }
    }
}

/// JSON-patch array index exactly as `gopkg.in/evanphx/json-patch.v4`
/// (v4.13.0, vendored by Kubernetes v1.37.3) resolves it in `partialArray`
/// `set` / `get` / `remove` (`patch.go:409-427`, `:468-522`) and `add`
/// (`patch.go:429-466`):
///
/// * the token goes through `strconv.Atoi`: an optional `+` / `-` sign and
///   leading zeros are accepted (`"01"` is `1`, `"+1"` is `1`, `"-0"` is `0`),
///   anything else (`""`, `"1.0"`, `"x"`, 64-bit overflow) is invalid;
/// * `SupportNegativeIndices` defaults to `true`, so a negative index counts
///   from the end: `-1` is the last element;
/// * `add` (`allow_end`) sees `len + 1` slots: `"-"` and `len` append, `-1`
///   also appends, `-(len + 1)` prepends;
/// * every other operation requires `idx < len` (and `"-"` is invalid).
pub(crate) fn parse_index(tok: &str, len: usize, allow_end: bool) -> Option<usize> {
    if tok == "-" {
        return allow_end.then_some(len);
    }
    // `i64::from_str` and Go's `strconv.Atoi` (64-bit `int`) accept and
    // reject the same spellings: optional sign, ASCII digits, no `_`.
    let idx: i64 = tok.parse().ok()?;
    let slots = if allow_end { len.checked_add(1)? } else { len };
    let signed_slots = i64::try_from(slots).ok()?;
    let idx = if idx < 0 {
        if idx < -signed_slots {
            return None;
        }
        idx + signed_slots
    } else {
        idx
    };
    let idx = usize::try_from(idx).ok()?;
    (idx < slots).then_some(idx)
}

fn wrap(v: ValueRef<'_>, pruned: bool) -> Ov<'_> {
    if pruned { Ov::Pruned(v) } else { Ov::Ref(v) }
}

fn expand_ref(v: ValueRef<'_>, pruned: bool) -> Option<Ov<'_>> {
    match v.kind() {
        ValueKind::Object => Some(Ov::Obj(
            v.object_entries()
                .filter(|(_, c)| !(pruned && c.is_null()))
                .map(|(k, c)| (Cow::Borrowed(k), wrap(c, pruned)))
                .collect(),
        )),
        ValueKind::Array => Some(Ov::Arr(v.array_iter().map(|c| wrap(c, pruned)).collect())),
        _ => None,
    }
}

impl<'a> Ov<'a> {
    /// JSON kind.
    pub(crate) fn kind(&self) -> ValueKind {
        match self {
            Self::Ref(v) | Self::Pruned(v) => v.kind(),
            Self::Arr(_) => ValueKind::Array,
            Self::Obj(_) => ValueKind::Object,
        }
    }

    /// True for JSON `null`.
    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Self::Ref(v) | Self::Pruned(v) if v.is_null())
    }

    /// Scalar value (`None` for containers).
    pub(crate) fn scalar(&self) -> Option<Scalar<'a>> {
        match self {
            Self::Ref(v) | Self::Pruned(v) => scalar_of(*v),
            Self::Arr(_) | Self::Obj(_) => None,
        }
    }

    /// Object member `key` (`None` for non-objects).
    pub(crate) fn field<'s>(&'s self, key: &str) -> Option<View<'s, 'a>> {
        match self {
            Self::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| View::Ov(v)),
            Self::Ref(v) => v.field(key).map(|c| View::Val(c, false)),
            Self::Pruned(v) => v
                .field(key)
                .filter(|c| !c.is_null())
                .map(|c| View::Val(c, true)),
            Self::Arr(_) => None,
        }
    }

    /// Reads member `key` of an object item as a comparable key.
    pub(crate) fn item_key(&self, key: &str) -> ItemKey<'a> {
        if self.kind() != ValueKind::Object {
            return ItemKey::NotMap(self.kind());
        }
        match self.field(key) {
            None => ItemKey::Missing,
            Some(f) => f.scalar().map_or(ItemKey::Uncomparable, ItemKey::Key),
        }
    }

    /// The `$patch` directive value of an object item, if any.
    pub(crate) fn directive(&self) -> Option<Option<Scalar<'a>>> {
        self.field("$patch").map(View::scalar)
    }

    /// Replaces an arena container by a one-level expansion (no-op otherwise).
    pub(crate) fn expand(&mut self) {
        let next = match *self {
            Self::Ref(v) => expand_ref(v, false),
            Self::Pruned(v) => expand_ref(v, true),
            Self::Arr(_) | Self::Obj(_) => None,
        };
        if let Some(n) = next {
            *self = n;
        }
    }

    /// Expands into an owned map, or hands `self` back for non-objects.
    pub(crate) fn into_map(mut self) -> Result<Map<'a>, Self> {
        self.expand();
        match self {
            Self::Obj(m) => Ok(m),
            other => Err(other),
        }
    }

    /// Expands into an owned list, or hands `self` back for non-arrays.
    pub(crate) fn into_list(mut self) -> Result<Vec<Self>, Self> {
        self.expand();
        match self {
            Self::Arr(a) => Ok(a),
            other => Err(other),
        }
    }

    /// Patch value with `null` object members discarded.
    pub(crate) fn pruned(self) -> Self {
        match self {
            Self::Ref(v) => Self::Pruned(v),
            other => other,
        }
    }
}

/// Position of `key` in an expanded map.
pub(crate) fn map_position(m: &Map<'_>, key: &str) -> Option<usize> {
    m.iter().position(|(k, _)| k == key)
}

/// Removes and returns member `key`.
pub(crate) fn map_take<'a>(m: &mut Map<'a>, key: &str) -> Option<Ov<'a>> {
    map_position(m, key).map(|i| m.swap_remove(i).1)
}

/// Nesting depth of an overlay value, or `None` once it exceeds `budget`.
pub(crate) fn depth_within(ov: &Ov<'_>, budget: usize) -> Option<usize> {
    match ov {
        Ov::Ref(v) | Ov::Pruned(v) => value_depth_within(*v, budget),
        Ov::Arr(items) => children_depth(items.iter(), budget),
        Ov::Obj(m) => children_depth(m.iter().map(|(_, v)| v), budget),
    }
}

fn children_depth<'x, 'a: 'x>(
    mut it: impl Iterator<Item = &'x Ov<'a>>,
    budget: usize,
) -> Option<usize> {
    let inner = budget.checked_sub(1)?;
    it.try_fold(0usize, |acc, c| depth_within(c, inner).map(|d| acc.max(d)))
        .map(|d| d + 1)
}

fn value_depth_within(v: ValueRef<'_>, budget: usize) -> Option<usize> {
    match v.kind() {
        ValueKind::Object | ValueKind::Array => {
            let inner = budget.checked_sub(1)?;
            let mut deepest = 0usize;
            for c in v.object_entries().map(|(_, c)| c).chain(v.array_iter()) {
                deepest = deepest.max(value_depth_within(c, inner)?);
            }
            Some(deepest + 1)
        }
        _ => Some(0),
    }
}

/// Materializes `ov` into `out`, returning the new node.
fn emit(out: &mut DynDoc, ov: &Ov<'_>) -> Result<NodeId, PatchError> {
    match ov {
        Ov::Ref(v) => out
            .clone_subtree_from(v.doc(), v.node_id())
            .map_err(|e| arena(&e)),
        Ov::Pruned(v) => emit_pruned(out, *v),
        Ov::Arr(items) => {
            let ids = items
                .iter()
                .map(|c| emit(out, c))
                .collect::<Result<Vec<_>, _>>()?;
            out.alloc_array(&ids).map_err(|e| arena(&e))
        }
        Ov::Obj(m) => {
            let ids = m
                .iter()
                .map(|(_, c)| emit(out, c))
                .collect::<Result<Vec<_>, _>>()?;
            let entries: Vec<(&str, NodeId)> = m.iter().map(|(k, _)| k.as_ref()).zip(ids).collect();
            out.alloc_object(&entries).map_err(|e| arena(&e))
        }
    }
}

fn emit_pruned(out: &mut DynDoc, v: ValueRef<'_>) -> Result<NodeId, PatchError> {
    match v.kind() {
        ValueKind::Object => {
            let mut entries: Vec<(&str, NodeId)> = Vec::with_capacity(v.len());
            for (k, c) in v.object_entries().filter(|(_, c)| !c.is_null()) {
                entries.push((k, emit_pruned(out, c)?));
            }
            out.alloc_object(&entries).map_err(|e| arena(&e))
        }
        ValueKind::Array => {
            let ids = v
                .array_iter()
                .map(|c| emit_pruned(out, c))
                .collect::<Result<Vec<_>, _>>()?;
            out.alloc_array(&ids).map_err(|e| arena(&e))
        }
        _ => out
            .clone_subtree_from(v.doc(), v.node_id())
            .map_err(|e| arena(&e)),
    }
}

/// Materializes the overlay into a fresh, compact, unshared [`DynDoc`].
///
/// Single pass: every node is emitted exactly once, bottom-up, straight into
/// the returned arena, whose root is then re-pointed at the emitted top node
/// ([`DynDoc::set_root`]) instead of being deep-cloned a second time. The only
/// extra node is the arena's initial `null` root slot (16 B, unreachable).
pub(crate) fn finish(ov: &Ov<'_>) -> Result<DynDoc, PatchError> {
    let mut out = DynDoc::null();
    let id = match ov {
        Ov::Ref(v) => out
            .clone_subtree_from(v.doc(), v.node_id())
            .map_err(|e| arena(&e))?,
        _ => emit(&mut out, ov)?,
    };
    out.set_root(id).map_err(|e| arena(&e))?;
    Ok(out)
}
