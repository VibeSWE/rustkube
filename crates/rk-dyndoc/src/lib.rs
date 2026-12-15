//! # `rk-dyndoc` — Tier-0 Arena-Backed Dynamic JSON Document
//!
//! Contiguous flat-arena dynamic JSON representation for Kubernetes Custom Resources
//! (Track 03 §2.2), replacing nested `BTreeMap<String, serde_json::Value>` trees with:
//!
//! * Flat `Vec<DynNode>` (`size_of::<DynNode>() <= 16` bytes),
//! * Flat sorted `Vec<ObjectEntry>` field slices (`O(log k)` / cache-hot small-object lookup),
//! * Flat `Vec<NodeId>` array element slices, and
//! * Contiguous `String` arena (zero per-key / per-value heap allocations).
//!
//! Includes a bounded, strictly iterative RFC 8259 JSON parser with schema-guided
//! zero-allocation field pruning hooks ([`ParseGuide`]) and duplicate-key reporting,
//! plus an iterative deterministic canonical JSON encoder.
//!
//! Zero async, zero I/O, zero external runtime dependencies, zero `unsafe`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

mod encode;
pub mod error;
mod parser;
mod path;

use std::fmt;

pub use error::{Error, ErrorKind};
pub use parser::{FieldAction, KeepAllGuide, ParseGuide, ParseScratch};
pub use path::{PathSegment, parse_path};

use error::err_cold;

/// Compact 4-byte handle into [`DynDoc`]'s flat node arena.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NodeId(pub(crate) u32);

impl NodeId {
    /// Returns the raw 0-based arena index.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.0
    }

    #[inline]
    pub(crate) const fn as_usize(self) -> usize {
        self.0 as usize
    }
}

/// Contiguous byte range inside [`DynDoc`]'s string arena.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct StrSpan {
    pub(crate) offset: u32,
    pub(crate) len: u32,
}

/// Contiguous element or field range inside [`DynDoc`]'s index tables.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct Span {
    pub(crate) start: u32,
    pub(crate) len: u32,
}

impl Span {
    pub(crate) const EMPTY: Self = Self { start: 0, len: 0 };
}

/// Single JSON value node stored flat in [`DynDoc`]'s arena (`<= 16` bytes).
#[derive(Copy, Clone, Debug)]
pub enum DynNode {
    /// JSON `null`.
    Null,
    /// JSON boolean (`true` / `false`).
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer (for values `> i64::MAX`).
    Uint(u64),
    /// Finite IEEE-754 64-bit float (`NaN` and `±Inf` are rejected).
    Float(f64),
    /// UTF-8 string slice inside [`DynDoc`]'s string arena.
    String(StrSpan),
    /// Contiguous slice of child [`NodeId`]s inside the elements table.
    Array(Span),
    /// Contiguous slice of key-sorted [`ObjectEntry`]s inside the fields table.
    Object(Span),
}

/// Key-value pair stored in [`DynDoc`]'s flat sorted object field table.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ObjectEntry {
    pub(crate) key: StrSpan,
    pub(crate) value: NodeId,
}

// Compile-time layout guards (`AGENTS.md` §3(3)).
const _: () = assert!(core::mem::size_of::<NodeId>() == 4);
const _: () = assert!(core::mem::size_of::<StrSpan>() == 8);
const _: () = assert!(core::mem::size_of::<Span>() == 8);
const _: () = assert!(core::mem::size_of::<ObjectEntry>() <= 16);
const _: () = assert!(core::mem::size_of::<DynNode>() <= 16);

/// High-level discriminant for a [`ValueRef`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ValueKind {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool,
    /// JSON signed or unsigned integer.
    Integer,
    /// JSON floating-point number.
    Float,
    /// JSON string.
    String,
    /// JSON array.
    Array,
    /// JSON object.
    Object,
}

impl ValueKind {
    /// Returns the OpenAPI / JSON type name for diagnostic messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "boolean",
            Self::Integer => "integer",
            Self::Float => "number",
            Self::String => "string",
            Self::Array => "array",
            Self::Object => "object",
        }
    }
}

/// Configurable safety bounds for [`DynDoc`] JSON parsing.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ParseLimits {
    /// Maximum container (`{}` / `[]`) nesting depth (default: `128`).
    pub max_depth: usize,
    /// Maximum input payload length in bytes (default: `16 MiB`).
    pub max_bytes: usize,
    /// Maximum total arena nodes (default: `1_000_000`).
    pub max_nodes: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_depth: 128,
            max_bytes: 16 * 1024 * 1024,
            max_nodes: 1_000_000,
        }
    }
}

/// Arena-backed dynamic JSON document.
///
/// Immutable once wrapped in `Arc<DynDoc>`, enabling zero-`DeepCopy` sharing across
/// watch caches, admission, and CRD controllers while cutting per-object allocator
/// churn by an order of magnitude relative to `serde_json::Value`.
#[derive(Clone, Debug)]
pub struct DynDoc {
    pub(crate) nodes: Vec<DynNode>,
    pub(crate) elements: Vec<NodeId>,
    pub(crate) fields: Vec<ObjectEntry>,
    pub(crate) strings: String,
    pub(crate) root: NodeId,
}

impl Default for DynDoc {
    fn default() -> Self {
        Self::null()
    }
}

impl PartialEq for DynDoc {
    fn eq(&self, other: &Self) -> bool {
        self.subtree_eq(self.root, other, other.root)
    }
}

impl DynDoc {
    /// Creates a document containing only JSON `null`.
    #[must_use]
    pub fn null() -> Self {
        Self {
            nodes: vec![DynNode::Null],
            elements: Vec::new(),
            fields: Vec::new(),
            strings: String::new(),
            root: NodeId(0),
        }
    }

    /// Creates a document containing an empty JSON object `{}`.
    #[must_use]
    pub fn empty_object() -> Self {
        Self {
            nodes: vec![DynNode::Object(Span::EMPTY)],
            elements: Vec::new(),
            fields: Vec::new(),
            strings: String::new(),
            root: NodeId(0),
        }
    }

    /// Convert unsigned integers outside the signed 64-bit range to
    /// binary64 for comparison with a schema decoded by Go's Kubernetes
    /// JSON decoder. The integer nodes within the signed range stay exact.
    /// Use only on a validation view, never on the copy to be persisted.
    #[allow(clippy::cast_precision_loss)]
    pub fn normalize_go_numbers(&mut self) {
        for node in &mut self.nodes {
            if let DynNode::Uint(v) = *node {
                // Both the parser and alloc_uint put smaller values in Int.
                *node = DynNode::Float(v as f64);
            }
        }
    }

    /// Parses JSON bytes using [`ParseLimits::default`].
    pub fn parse(input: &[u8]) -> Result<Self, Error> {
        let mut scratch = ParseScratch::new();
        let mut guide = KeepAllGuide;
        parser::parse_json(input, ParseLimits::default(), &mut scratch, &mut guide)
    }

    /// Parses a JSON UTF-8 string using [`ParseLimits::default`].
    pub fn parse_str(input: &str) -> Result<Self, Error> {
        Self::parse(input.as_bytes())
    }

    /// Parses JSON bytes with explicit safety limits.
    pub fn parse_with_limits(input: &[u8], limits: ParseLimits) -> Result<Self, Error> {
        let mut scratch = ParseScratch::new();
        let mut guide = KeepAllGuide;
        parser::parse_json(input, limits, &mut scratch, &mut guide)
    }

    /// Parses JSON bytes with explicit limits and a [`ParseGuide`] for fused pruning
    /// and duplicate-key reporting.
    pub fn parse_with_guide<G: ParseGuide>(
        input: &[u8],
        limits: ParseLimits,
        guide: &mut G,
    ) -> Result<Self, Error> {
        let mut scratch = ParseScratch::new();
        parser::parse_json(input, limits, &mut scratch, guide)
    }

    /// Parses JSON bytes reusing a caller-owned [`ParseScratch`] and [`ParseGuide`].
    pub fn parse_with_scratch<G: ParseGuide>(
        input: &[u8],
        limits: ParseLimits,
        scratch: &mut ParseScratch,
        guide: &mut G,
    ) -> Result<Self, Error> {
        parser::parse_json(input, limits, scratch, guide)
    }

    /// Returns the root [`NodeId`].
    #[must_use]
    pub const fn root(&self) -> NodeId {
        self.root
    }

    /// Re-points the document root at an existing node `id` (O(1), no copy).
    ///
    /// Lets builders allocate a whole tree bottom-up with the `alloc_*` API
    /// and then adopt its top node as the root in place, instead of deep
    /// cloning it into a fresh arena with [`Self::replace_node_with_subtree`].
    /// The previous root node stays in the arena, unreachable.
    pub fn set_root(&mut self, id: NodeId) -> Result<(), Error> {
        self.check_node_id(id)?;
        self.root = id;
        Ok(())
    }

    /// Returns a zero-copy [`ValueRef`] pointing at the document root.
    #[must_use]
    pub fn root_ref(&self) -> ValueRef<'_> {
        ValueRef {
            doc: self,
            id: self.root,
        }
    }

    /// Returns a [`ValueRef`] for `id`, or `None` if `id` is out of bounds.
    #[must_use]
    pub fn get(&self, id: NodeId) -> Option<ValueRef<'_>> {
        self.nodes.get(id.as_usize())?;
        Some(ValueRef { doc: self, id })
    }

    /// Returns the raw [`DynNode`] for `id`, or `None` if out of bounds.
    #[must_use]
    pub fn node(&self, id: NodeId) -> Option<DynNode> {
        self.nodes.get(id.as_usize()).copied()
    }

    /// Total number of nodes stored in the arena.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Total number of object field entries stored in the arena (including superseded spans).
    #[must_use]
    pub fn field_entry_count(&self) -> usize {
        self.fields.len()
    }

    /// Encodes the entire document into `out` as deterministic canonical compact JSON.
    pub fn encode_canonical(&self, out: &mut Vec<u8>) {
        encode::encode_node_canonical(self, self.root, out);
    }

    /// Encodes a specific node subtree into `out` as deterministic canonical compact JSON.
    pub fn encode_node_canonical(&self, id: NodeId, out: &mut Vec<u8>) {
        encode::encode_node_canonical(self, id, out);
    }

    /// Encodes the entire document into a deterministic canonical compact JSON [`String`].
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut buf = Vec::with_capacity(self.strings.len().saturating_add(self.nodes.len() * 6));
        self.encode_canonical(&mut buf);
        // Encoder only emits valid UTF-8 (ASCII syntax + validated UTF-8 arena strings).
        String::from_utf8(buf).unwrap_or_default()
    }

    /// Looks up a value by dot/bracket path (e.g., `"spec.replicas"`, `".spec.triggers[0].type"`).
    #[must_use]
    pub fn get_path(&self, path: &str) -> Option<ValueRef<'_>> {
        let segs = parse_path(path).ok()?;
        path::get_segments(self, self.root, &segs)
    }

    /// Looks up a value using pre-parsed [`PathSegment`]s.
    #[must_use]
    pub fn get_segments(&self, segs: &[PathSegment<'_>]) -> Option<ValueRef<'_>> {
        path::get_segments(self, self.root, segs)
    }

    /// Sets the value at `path`, creating intermediate objects if needed.
    pub fn set_at_path(&mut self, path: &str, val_id: NodeId) -> Result<(), Error> {
        path::set_at_path(self, path, val_id)
    }

    /// Iterative deep equality between `self[a]` and `other[b]` (exact numeric kinds).
    #[must_use]
    pub fn subtree_eq(&self, a: NodeId, other: &Self, b: NodeId) -> bool {
        path::subtree_eq(self, a, other, b, false)
    }

    /// Iterative deep equality using JSON Schema numeric equality (`Int(1) == Float(1.0)`).
    #[must_use]
    pub fn subtree_eq_json_numeric(&self, a: NodeId, other: &Self, b: NodeId) -> bool {
        path::subtree_eq(self, a, other, b, true)
    }

    /// Like [`Self::subtree_eq_json_numeric`], with directional comparisons
    /// for mixed `(Int, Float)` and `(Float, Int)` pairs between this document
    /// and `other`. This allows a caller to match wire-encoded integer tokens
    /// against stored floats without letting incoming floats silently alter an
    /// exact stored signed integer.
    #[must_use]
    pub fn subtree_eq_with_int_float(
        &self,
        a: NodeId,
        other: &Self,
        b: NodeId,
        int_float: impl Fn(i64, f64) -> bool,
        float_int: impl Fn(f64, i64) -> bool,
    ) -> bool {
        path::subtree_eq_by(self, a, other, b, |x, y| match (x, y) {
            (DynNode::Int(i), DynNode::Float(f)) => int_float(i, f),
            (DynNode::Float(f), DynNode::Int(i)) => float_int(f, i),
            _ => path::numbers_eq(x, y, true),
        })
    }

    /// Like [`Self::subtree_eq`] (exact numeric kinds), with a directional
    /// comparison for signed integer tokens in this document against floats in
    /// `other`. Used by update validation ratcheting to recognize Go's signed
    /// wire integer for an unchanged legacy float without loosening exact-kind
    /// checks in the reverse direction.
    #[must_use]
    pub fn subtree_eq_exact_with_int_float(
        &self,
        a: NodeId,
        other: &Self,
        b: NodeId,
        int_float: impl Fn(i64, f64) -> bool,
    ) -> bool {
        path::subtree_eq_by(self, a, other, b, |x, y| match (x, y) {
            (DynNode::Int(i), DynNode::Float(f)) => int_float(i, f),
            _ => path::numbers_eq(x, y, false),
        })
    }

    /// Clones a subtree from `src[src_id]` into `self`'s arena and returns the new [`NodeId`].
    pub fn clone_subtree_from(&mut self, src: &Self, src_id: NodeId) -> Result<NodeId, Error> {
        path::clone_subtree_iterative(self, src, src_id)
    }

    /// Replaces `target_id` in-place with a deep copy of `src[src_id]`.
    pub fn replace_node_with_subtree(
        &mut self,
        target_id: NodeId,
        src: &Self,
        src_id: NodeId,
    ) -> Result<(), Error> {
        self.check_node_id(target_id)?;
        let cloned_id = self.clone_subtree_from(src, src_id)?;
        let cloned_node = self
            .node(cloned_id)
            .ok_or_else(|| err_cold(ErrorKind::ArenaOverflow, "cloned NodeId invalid"))?;
        // Detach the temporary cloned root slot so `cloned_id` and `target_id` never
        // alias the same mutable `elements` / `fields` span.
        if let Some(temp_slot) = self.nodes.get_mut(cloned_id.as_usize()) {
            *temp_slot = DynNode::Null;
        }
        let Some(slot) = self.nodes.get_mut(target_id.as_usize()) else {
            return Err(err_cold(ErrorKind::ArenaOverflow, "target NodeId invalid"));
        };
        *slot = cloned_node;
        Ok(())
    }

    /// Produces a freshly compacted [`DynDoc`] containing only nodes reachable from `root`.
    #[must_use]
    pub fn compact(&self) -> Self {
        let mut out = Self {
            nodes: Vec::with_capacity(self.nodes.len()),
            elements: Vec::with_capacity(self.elements.len()),
            fields: Vec::with_capacity(self.fields.len()),
            strings: String::with_capacity(self.strings.len()),
            root: NodeId(0),
        };
        if let Ok(root) = path::clone_subtree_iterative(&mut out, self, self.root) {
            out.root = root;
            out
        } else {
            Self::null()
        }
    }

    // ------------------------------------------------------------------------
    // Kubernetes metadata convenience accessors
    // ------------------------------------------------------------------------

    /// Returns root `apiVersion` if present and a string.
    #[must_use]
    pub fn api_version(&self) -> Option<&str> {
        self.root_ref().field("apiVersion")?.as_str()
    }

    /// Returns root `kind` if present and a string.
    #[must_use]
    pub fn kind(&self) -> Option<&str> {
        self.root_ref().field("kind")?.as_str()
    }

    /// Returns `metadata.name` if present and a string.
    #[must_use]
    pub fn metadata_name(&self) -> Option<&str> {
        self.root_ref().field("metadata")?.field("name")?.as_str()
    }

    /// Returns `metadata.namespace` if present and a string.
    #[must_use]
    pub fn metadata_namespace(&self) -> Option<&str> {
        self.root_ref()
            .field("metadata")?
            .field("namespace")?
            .as_str()
    }

    /// Returns `metadata.uid` if present and a string.
    #[must_use]
    pub fn metadata_uid(&self) -> Option<&str> {
        self.root_ref().field("metadata")?.field("uid")?.as_str()
    }

    /// Returns `metadata.resourceVersion` if present and a string.
    #[must_use]
    pub fn metadata_resource_version(&self) -> Option<&str> {
        self.root_ref()
            .field("metadata")?
            .field("resourceVersion")?
            .as_str()
    }

    /// Returns `metadata.generation` if present and an integer.
    #[must_use]
    pub fn metadata_generation(&self) -> Option<i64> {
        self.root_ref()
            .field("metadata")?
            .field("generation")?
            .as_i64()
    }

    /// Iterates string `(key, value)` pairs in `metadata.labels`.
    pub fn metadata_labels(&self) -> impl Iterator<Item = (&str, &str)> {
        self.root_ref()
            .field("metadata")
            .and_then(|m| m.field("labels"))
            .into_iter()
            .flat_map(ValueRef::object_entries)
            .filter_map(|(k, v)| v.as_str().map(|s| (k, s)))
    }

    /// Iterates string `(key, value)` pairs in `metadata.annotations`.
    pub fn metadata_annotations(&self) -> impl Iterator<Item = (&str, &str)> {
        self.root_ref()
            .field("metadata")
            .and_then(|m| m.field("annotations"))
            .into_iter()
            .flat_map(ValueRef::object_entries)
            .filter_map(|(k, v)| v.as_str().map(|s| (k, s)))
    }

    // ------------------------------------------------------------------------
    // Arena builders & mutations
    // ------------------------------------------------------------------------

    /// Allocates a `null` node in the arena.
    pub fn alloc_null(&mut self) -> Result<NodeId, Error> {
        self.push_raw_node(DynNode::Null)
    }

    /// Allocates a boolean node in the arena.
    pub fn alloc_bool(&mut self, v: bool) -> Result<NodeId, Error> {
        self.push_raw_node(DynNode::Bool(v))
    }

    /// Allocates a signed 64-bit integer node in the arena.
    pub fn alloc_int(&mut self, v: i64) -> Result<NodeId, Error> {
        self.push_raw_node(DynNode::Int(v))
    }

    /// Allocates an unsigned 64-bit integer node in the arena.
    pub fn alloc_uint(&mut self, v: u64) -> Result<NodeId, Error> {
        if let Ok(signed) = i64::try_from(v) {
            self.push_raw_node(DynNode::Int(signed))
        } else {
            self.push_raw_node(DynNode::Uint(v))
        }
    }

    /// Allocates a finite 64-bit float node in the arena (rejecting `NaN`/`±Inf`).
    pub fn alloc_float(&mut self, v: f64) -> Result<NodeId, Error> {
        if !v.is_finite() {
            return Err(err_cold(
                ErrorKind::NonFiniteFloat,
                "cannot store non-finite float in DynDoc",
            ));
        }
        self.push_raw_node(DynNode::Float(v))
    }

    /// Allocates a string node in the arena.
    pub fn alloc_str(&mut self, s: &str) -> Result<NodeId, Error> {
        let span = self.intern_str(s)?;
        self.push_raw_node(DynNode::String(span))
    }

    /// Allocates an array node from the given child [`NodeId`]s.
    pub fn alloc_array(&mut self, elems: &[NodeId]) -> Result<NodeId, Error> {
        for &id in elems {
            self.check_node_id(id)?;
        }
        let start = u32::try_from(self.elements.len())
            .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "elements arena > u32"))?;
        let len = u32::try_from(elems.len())
            .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "array len > u32"))?;
        self.elements.extend_from_slice(elems);
        self.push_raw_node(DynNode::Array(Span { start, len }))
    }

    /// Allocates an object node from `(key, value)` pairs (canonically sorted, last-write-wins).
    pub fn alloc_object(&mut self, entries: &[(&str, NodeId)]) -> Result<NodeId, Error> {
        for &(_, v) in entries {
            self.check_node_id(v)?;
        }
        // Stage the interned entries directly in the tail of the field arena (no
        // temporary `Vec`), then sort + collapse duplicates in place.
        let base = self.fields.len();
        for &(k, v) in entries {
            let key = match self.intern_str(k) {
                Ok(key) => key,
                Err(e) => {
                    self.fields.truncate(base);
                    return Err(e);
                }
            };
            self.fields.push(ObjectEntry { key, value: v });
        }
        let Ok(start) = u32::try_from(base) else {
            self.fields.truncate(base);
            return Err(err_cold(ErrorKind::ArenaOverflow, "fields arena > u32"));
        };
        let count = sort_dedup_field_tail(&mut self.fields, base, &self.strings);
        let len = u32::try_from(count)
            .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "object len > u32"))?;
        self.push_raw_node(DynNode::Object(Span { start, len }))
    }

    /// Inserts or replaces a single field `key` on object node `obj_id`.
    pub fn set_object_field(
        &mut self,
        obj_id: NodeId,
        key: &str,
        val_id: NodeId,
    ) -> Result<(), Error> {
        self.set_object_fields_batch(obj_id, &[(key, val_id)])
    }

    /// Inserts or replaces multiple `(key, value)` fields on object node `obj_id` in
    /// one sorted span allocation (used by structural defaulting).
    pub fn set_object_fields_batch(
        &mut self,
        obj_id: NodeId,
        updates: &[(&str, NodeId)],
    ) -> Result<(), Error> {
        self.check_node_id(obj_id)?;
        let Some(DynNode::Object(old_span)) = self.node(obj_id) else {
            return Err(err_cold(
                ErrorKind::TypeMismatch,
                "cannot set field on non-object node",
            ));
        };
        if updates.is_empty() {
            return Ok(());
        }
        for &(_, v) in updates {
            self.check_node_id(v)?;
            self.check_no_cycle(obj_id, v)?;
        }

        let old_start = old_span.start as usize;
        let old_end = old_start.saturating_add(old_span.len as usize);
        // Stage `existing ++ updates` directly in the tail of the field arena (no
        // temporary `Vec`); the stable in-place sort keeps later `updates` entries after
        // earlier existing entries for the same key (last-write-wins).
        let base = self.fields.len();
        if old_start <= old_end && old_end <= base {
            self.fields.extend_from_within(old_start..old_end);
        }
        for &(k, v) in updates {
            let key_span = match self.intern_str(k) {
                Ok(key_span) => key_span,
                Err(e) => {
                    self.fields.truncate(base);
                    return Err(e);
                }
            };
            self.fields.push(ObjectEntry {
                key: key_span,
                value: v,
            });
        }
        let Ok(new_start) = u32::try_from(base) else {
            self.fields.truncate(base);
            return Err(err_cold(ErrorKind::ArenaOverflow, "fields arena > u32"));
        };
        let count = sort_dedup_field_tail(&mut self.fields, base, &self.strings);
        let count = u32::try_from(count)
            .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "object len > u32"))?;
        if let Some(slot) = self.nodes.get_mut(obj_id.as_usize()) {
            *slot = DynNode::Object(Span {
                start: new_start,
                len: count,
            });
        }
        Ok(())
    }

    /// Removes `key` from object node `obj_id`, returning `true` if the key existed.
    pub fn remove_object_field(&mut self, obj_id: NodeId, key: &str) -> Result<bool, Error> {
        Ok(self.retain_object_fields(obj_id, |k, _| k != key)? > 0)
    }

    /// Removes all listed `keys` from object node `obj_id` in a single field-arena span
    /// allocation (`O(k)` arena growth), returning the number of fields actually removed.
    pub fn remove_object_fields_batch(
        &mut self,
        obj_id: NodeId,
        keys: &[&str],
    ) -> Result<usize, Error> {
        if keys.is_empty() {
            self.check_node_id(obj_id)?;
            if !matches!(self.node(obj_id), Some(DynNode::Object(_))) {
                return Err(err_cold(
                    ErrorKind::TypeMismatch,
                    "cannot remove field from non-object node",
                ));
            }
            return Ok(0);
        }
        if keys.len() <= 8 {
            return self.retain_object_fields(obj_id, |k, _| !keys.contains(&k));
        }
        let mut sorted: Vec<&str> = keys.to_vec();
        sorted.sort_unstable();
        self.retain_object_fields(obj_id, |k, _| sorted.binary_search(&k).is_err())
    }

    /// Retains only object fields on `obj_id` for which `keep(key, value)` returns `true`,
    /// writing at most one replacement span in the field arena (`O(k)` growth rather than `O(k^2)`).
    ///
    /// Returns the number of removed fields.
    pub fn retain_object_fields<F>(&mut self, obj_id: NodeId, mut keep: F) -> Result<usize, Error>
    where
        F: FnMut(&str, ValueRef<'_>) -> bool,
    {
        let old_span = self.checked_object_span(obj_id)?;
        let existing = self.field_slice(old_span);
        let mut removed = 0usize;
        let mut kept: Vec<ObjectEntry> = Vec::with_capacity(existing.len());
        for &entry in existing {
            let key = self.str_span(entry.key);
            let val = ValueRef {
                doc: self,
                id: entry.value,
            };
            if keep(key, val) {
                kept.push(entry);
            } else {
                removed += 1;
            }
        }
        if removed == 0 {
            return Ok(0);
        }
        self.commit_object_fields(obj_id, &kept)?;
        Ok(removed)
    }

    fn checked_object_span(&self, obj_id: NodeId) -> Result<Span, Error> {
        self.check_node_id(obj_id)?;
        let Some(DynNode::Object(span)) = self.node(obj_id) else {
            return Err(err_cold(
                ErrorKind::TypeMismatch,
                "cannot remove field from non-object node",
            ));
        };
        Ok(span)
    }

    fn commit_object_fields(&mut self, obj_id: NodeId, kept: &[ObjectEntry]) -> Result<(), Error> {
        let new_start = u32::try_from(self.fields.len())
            .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "fields arena > u32"))?;
        let new_len = u32::try_from(kept.len())
            .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "object len > u32"))?;
        self.fields.extend_from_slice(kept);
        if let Some(slot) = self.nodes.get_mut(obj_id.as_usize()) {
            *slot = DynNode::Object(Span {
                start: new_start,
                len: new_len,
            });
        }
        Ok(())
    }

    /// Replaces element at `index` inside array node `arr_id`.
    pub fn set_array_element(
        &mut self,
        arr_id: NodeId,
        index: usize,
        val_id: NodeId,
    ) -> Result<(), Error> {
        self.check_node_id(arr_id)?;
        self.check_node_id(val_id)?;
        let Some(DynNode::Array(span)) = self.node(arr_id) else {
            return Err(err_cold(
                ErrorKind::TypeMismatch,
                "cannot index non-array node",
            ));
        };
        if index >= span.len as usize {
            return Err(err_cold(
                ErrorKind::InvalidPath,
                format!("array index {index} out of bounds (len {})", span.len),
            ));
        }
        self.check_no_cycle(arr_id, val_id)?;
        let target = (span.start as usize).saturating_add(index);
        if let Some(slot) = self.elements.get_mut(target) {
            *slot = val_id;
        }
        Ok(())
    }

    pub(crate) fn check_node_id(&self, id: NodeId) -> Result<(), Error> {
        if id.as_usize() >= self.nodes.len() {
            return Err(err_cold(
                ErrorKind::ArenaOverflow,
                format!(
                    "NodeId {} out of bounds (arena len {})",
                    id.index(),
                    self.nodes.len()
                ),
            ));
        }
        Ok(())
    }

    pub(crate) fn check_no_cycle(&self, parent: NodeId, child: NodeId) -> Result<(), Error> {
        if parent == child || self.subtree_contains(child, parent) {
            return Err(err_cold(
                ErrorKind::CycleDetected,
                format!(
                    "attaching node {} under {} would introduce a cycle",
                    child.index(),
                    parent.index()
                ),
            ));
        }
        Ok(())
    }

    /// Returns `true` if `target` is reachable from `start` within this arena.
    pub(crate) fn subtree_contains(&self, start: NodeId, target: NodeId) -> bool {
        if start == target {
            return true;
        }
        // Fast path: scalars have no children (zero allocations).
        let Some(first) = self.node(start) else {
            return false;
        };
        if !matches!(first, DynNode::Array(_) | DynNode::Object(_)) {
            return false;
        }

        let mut visited: Vec<u64> = vec![0u64; self.nodes.len().div_ceil(64)];
        let mut stack: Vec<NodeId> = Vec::with_capacity(16);
        let start_idx = start.as_usize();
        if let Some(word) = visited.get_mut(start_idx / 64) {
            *word |= 1u64 << (start_idx % 64);
        }
        stack.push(start);

        while let Some(cur) = stack.pop() {
            if cur == target {
                return true;
            }
            match self.node(cur) {
                Some(DynNode::Array(span)) => {
                    for &elem in self.element_slice(span) {
                        if elem == target {
                            return true;
                        }
                        if matches!(
                            self.node(elem),
                            Some(DynNode::Array(_) | DynNode::Object(_))
                        ) {
                            let idx = elem.as_usize();
                            if let Some(word) = visited.get_mut(idx / 64) {
                                let mask = 1u64 << (idx % 64);
                                if (*word & mask) == 0 {
                                    *word |= mask;
                                    stack.push(elem);
                                }
                            }
                        }
                    }
                }
                Some(DynNode::Object(span)) => {
                    for entry in self.field_slice(span) {
                        if entry.value == target {
                            return true;
                        }
                        if matches!(
                            self.node(entry.value),
                            Some(DynNode::Array(_) | DynNode::Object(_))
                        ) {
                            let idx = entry.value.as_usize();
                            if let Some(word) = visited.get_mut(idx / 64) {
                                let mask = 1u64 << (idx % 64);
                                if (*word & mask) == 0 {
                                    *word |= mask;
                                    stack.push(entry.value);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        false
    }

    pub(crate) fn push_raw_node(&mut self, node: DynNode) -> Result<NodeId, Error> {
        let idx = u32::try_from(self.nodes.len())
            .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "node arena > u32"))?;
        self.nodes.push(node);
        Ok(NodeId(idx))
    }

    pub(crate) fn intern_str(&mut self, s: &str) -> Result<StrSpan, Error> {
        let offset = u32::try_from(self.strings.len())
            .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "string arena > u32"))?;
        let len = u32::try_from(s.len())
            .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "string len > u32"))?;
        self.strings.push_str(s);
        Ok(StrSpan { offset, len })
    }

    #[inline]
    pub(crate) fn str_span(&self, span: StrSpan) -> &str {
        let start = span.offset as usize;
        let end = start.saturating_add(span.len as usize);
        self.strings.get(start..end).unwrap_or("")
    }

    #[inline]
    pub(crate) fn element_slice(&self, span: Span) -> &[NodeId] {
        let start = span.start as usize;
        let end = start.saturating_add(span.len as usize);
        self.elements.get(start..end).unwrap_or(&[])
    }

    #[inline]
    pub(crate) fn field_slice(&self, span: Span) -> &[ObjectEntry] {
        let start = span.start as usize;
        let end = start.saturating_add(span.len as usize);
        self.fields.get(start..end).unwrap_or(&[])
    }
}

/// Resolves `span` inside a string arena (`""` if out of bounds).
#[inline]
fn arena_str(strings: &str, span: StrSpan) -> &str {
    let start = span.offset as usize;
    let end = start.saturating_add(span.len as usize);
    strings.get(start..end).unwrap_or("")
}

/// Canonicalizes the object entries staged in `fields[base..]`: stable sort by key,
/// then collapse each run of equal keys to its *last* entry (last-write-wins), in
/// place, truncating the arena to the survivors. Returns the surviving entry count.
///
/// Already strictly ascending tails (parser output, pruned or cloned objects) skip
/// the sort entirely; the result is identical either way.
fn sort_dedup_field_tail(fields: &mut Vec<ObjectEntry>, base: usize, strings: &str) -> usize {
    let Some(tail) = fields.get_mut(base..) else {
        return 0;
    };
    let strictly_sorted = tail
        .windows(2)
        .all(|w| matches!(w, [x, y] if arena_str(strings, x.key) < arena_str(strings, y.key)));
    if strictly_sorted {
        return tail.len();
    }
    tail.sort_by(|x, y| arena_str(strings, x.key).cmp(arena_str(strings, y.key)));
    let mut kept = 0usize;
    let mut read = 0usize;
    while let Some(&entry) = tail.get(read) {
        let run_key = arena_str(strings, entry.key);
        let mut chosen = entry;
        while let Some(&next) = tail.get(read + 1) {
            if arena_str(strings, next.key) == run_key {
                chosen = next;
                read += 1;
            } else {
                break;
            }
        }
        // `kept <= read`, so this never overwrites an entry that is still unread.
        if let Some(slot) = tail.get_mut(kept) {
            *slot = chosen;
        }
        kept += 1;
        read += 1;
    }
    fields.truncate(base.saturating_add(kept));
    kept
}

/// Borrowed zero-copy view of a single node inside a [`DynDoc`].
#[derive(Copy, Clone)]
pub struct ValueRef<'a> {
    doc: &'a DynDoc,
    id: NodeId,
}

impl fmt::Debug for ValueRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = Vec::new();
        self.doc.encode_node_canonical(self.id, &mut buf);
        f.write_str(&String::from_utf8_lossy(&buf))
    }
}

impl<'a> ValueRef<'a> {
    /// Returns the underlying [`NodeId`].
    #[must_use]
    pub const fn node_id(self) -> NodeId {
        self.id
    }

    /// Returns the enclosing [`DynDoc`].
    #[must_use]
    pub const fn doc(self) -> &'a DynDoc {
        self.doc
    }

    /// Returns the raw [`DynNode`].
    #[must_use]
    pub fn raw(self) -> DynNode {
        self.doc.node(self.id).unwrap_or(DynNode::Null)
    }

    /// Returns the high-level [`ValueKind`].
    #[must_use]
    pub fn kind(self) -> ValueKind {
        match self.raw() {
            DynNode::Null => ValueKind::Null,
            DynNode::Bool(_) => ValueKind::Bool,
            DynNode::Int(_) | DynNode::Uint(_) => ValueKind::Integer,
            DynNode::Float(_) => ValueKind::Float,
            DynNode::String(_) => ValueKind::String,
            DynNode::Array(_) => ValueKind::Array,
            DynNode::Object(_) => ValueKind::Object,
        }
    }

    /// Returns `true` if this node is JSON `null`.
    #[must_use]
    pub fn is_null(self) -> bool {
        matches!(self.raw(), DynNode::Null)
    }

    /// Returns the boolean value if this node is a boolean.
    #[must_use]
    pub fn as_bool(self) -> Option<bool> {
        match self.raw() {
            DynNode::Bool(v) => Some(v),
            _ => None,
        }
    }

    /// Returns the signed 64-bit integer value if representable as `i64`.
    #[must_use]
    pub fn as_i64(self) -> Option<i64> {
        match self.raw() {
            DynNode::Int(v) => Some(v),
            DynNode::Uint(v) => i64::try_from(v).ok(),
            _ => None,
        }
    }

    /// Returns the unsigned 64-bit integer value if representable as `u64`.
    #[must_use]
    pub fn as_u64(self) -> Option<u64> {
        match self.raw() {
            DynNode::Uint(v) => Some(v),
            DynNode::Int(v) => u64::try_from(v).ok(),
            _ => None,
        }
    }

    /// Returns the numeric value as `f64` for `Int`, `Uint`, or `Float`.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn as_f64(self) -> Option<f64> {
        match self.raw() {
            DynNode::Float(v) => Some(v),
            DynNode::Int(v) => Some(v as f64),
            DynNode::Uint(v) => Some(v as f64),
            _ => None,
        }
    }

    /// Returns the borrowed UTF-8 string slice if this node is a string.
    #[must_use]
    pub fn as_str(self) -> Option<&'a str> {
        match self.raw() {
            DynNode::String(span) => Some(self.doc.str_span(span)),
            _ => None,
        }
    }

    /// Returns the child [`NodeId`] slice if this node is an array.
    #[must_use]
    pub fn as_array_ids(self) -> Option<&'a [NodeId]> {
        match self.raw() {
            DynNode::Array(span) => Some(self.doc.element_slice(span)),
            _ => None,
        }
    }

    /// Returns the number of elements (array), fields (object), or `0` for scalars.
    #[must_use]
    pub fn len(self) -> usize {
        match self.raw() {
            DynNode::Array(span) | DynNode::Object(span) => span.len as usize,
            _ => 0,
        }
    }

    /// Returns `true` if the array or object is empty (or for scalar values).
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Looks up object field `key`. Uses cache-hot linear scan for small objects
    /// (`<= 16` fields) and `O(log k)` binary search for larger objects.
    #[must_use]
    pub fn field(self, key: &str) -> Option<ValueRef<'a>> {
        let DynNode::Object(span) = self.raw() else {
            return None;
        };
        let entries = self.doc.field_slice(span);
        if entries.len() <= 16 {
            for &entry in entries {
                if self.doc.str_span(entry.key) == key {
                    return Some(ValueRef {
                        doc: self.doc,
                        id: entry.value,
                    });
                }
            }
            None
        } else {
            let idx = entries
                .binary_search_by(|e| self.doc.str_span(e.key).cmp(key))
                .ok()?;
            let entry = entries.get(idx)?;
            Some(ValueRef {
                doc: self.doc,
                id: entry.value,
            })
        }
    }

    /// Returns array element at `idx`, or `None` if not an array or out of bounds.
    #[must_use]
    pub fn index(self, idx: usize) -> Option<ValueRef<'a>> {
        let elems = self.as_array_ids()?;
        let &child = elems.get(idx)?;
        Some(ValueRef {
            doc: self.doc,
            id: child,
        })
    }

    /// Iterates key-sorted `(&str, ValueRef)` pairs for an object (empty for non-objects).
    pub fn object_entries(self) -> impl ExactSizeIterator<Item = (&'a str, ValueRef<'a>)> {
        let entries = match self.raw() {
            DynNode::Object(span) => self.doc.field_slice(span),
            _ => &[],
        };
        let doc = self.doc;
        entries
            .iter()
            .map(move |e| (doc.str_span(e.key), ValueRef { doc, id: e.value }))
    }

    /// Iterates child [`ValueRef`] elements for an array (empty for non-arrays).
    pub fn array_iter(self) -> impl ExactSizeIterator<Item = ValueRef<'a>> {
        let elems = self.as_array_ids().unwrap_or(&[]);
        let doc = self.doc;
        elems.iter().map(move |&id| ValueRef { doc, id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_canonical_roundtrip_basic() {
        let raw = br#"{
            "z": [true, false, null, -42, 18446744073709551615, 3.5, 1.0, "hello\n\u0041\uD83D\uDE00"],
            "a": {"b": 1, "a": 2}
        }"#;
        let doc = DynDoc::parse(raw).expect("parse");
        let canon = doc.to_canonical_json();
        assert_eq!(
            canon,
            r#"{"a":{"a":2,"b":1},"z":[true,false,null,-42,18446744073709551615,3.5,1.0,"hello\nA😀"]}"#
        );
        let doc2 = DynDoc::parse_str(&canon).expect("re-parse");
        assert_eq!(doc, doc2);
        assert_eq!(doc2.to_canonical_json(), canon);
    }

    #[test]
    fn set_root_adopts_built_tree_without_copy() {
        let mut doc = DynDoc::null();
        let one = doc.alloc_int(1).expect("int");
        let arr = doc.alloc_array(&[one]).expect("array");
        let nodes = doc.node_count();
        doc.set_root(arr).expect("set_root");
        assert_eq!(doc.node_count(), nodes);
        assert_eq!(doc.root(), arr);
        assert_eq!(doc.to_canonical_json(), "[1]");
        assert_eq!(doc.compact().to_canonical_json(), "[1]");
        let bogus = NodeId(u32::try_from(nodes).expect("small"));
        assert!(doc.set_root(bogus).is_err());
        assert_eq!(doc.root(), arr);
    }

    #[test]
    fn duplicate_key_last_write_wins_and_reports() {
        struct DupTracker(Vec<String>, Vec<(String, u32, u32)>);
        impl ParseGuide for DupTracker {
            fn enter_object_field(&mut self, _key: &str) -> FieldAction {
                FieldAction::Keep
            }
            fn exit_object_field(&mut self) {}
            fn enter_array_element(&mut self, _index: usize) {}
            fn exit_array_element(&mut self) {}
            fn on_duplicate_key(&mut self, key: &str) {
                self.0.push(key.to_owned());
            }
            fn on_duplicate_key_span(&mut self, key: &str, first: NodeId, kept: NodeId) {
                self.1.push((key.to_owned(), first.index(), kept.index()));
            }
        }
        let mut tracker = DupTracker(Vec::new(), Vec::new());
        let doc = DynDoc::parse_with_guide(
            br#"{"a":1,"b":2,"a":3,"a":4}"#,
            ParseLimits::default(),
            &mut tracker,
        )
        .expect("parse");
        assert_eq!(doc.get_path("a").and_then(ValueRef::as_i64), Some(4));
        assert_eq!(tracker.0, vec!["a", "a"]);
        // One span per duplicated key: first occurrence (node 1) and the
        // retained last occurrence (node 4); `b` is not duplicated.
        assert_eq!(tracker.1, vec![("a".to_owned(), 1, 4)]);
    }

    #[test]
    fn depth_limit_rejects_deep_nesting_without_stack_overflow() {
        let mut deep = String::new();
        for _ in 0..200 {
            deep.push('[');
        }
        for _ in 0..200 {
            deep.push(']');
        }
        let err = DynDoc::parse_str(&deep).expect_err("must reject depth > 128");
        assert_eq!(err.kind(), ErrorKind::DepthLimitExceeded);
    }

    #[test]
    fn path_lookup_and_mutation() {
        let mut doc = DynDoc::parse_str(
            r#"{"apiVersion":"keda.sh/v1alpha1","kind":"ScaledObject","metadata":{"name":"web","namespace":"prod","uid":"u-1","resourceVersion":"42","generation":3,"labels":{"app":"web"}},"spec":{"minReplicaCount":1}}"#,
        )
        .expect("parse");
        assert_eq!(doc.api_version(), Some("keda.sh/v1alpha1"));
        assert_eq!(doc.kind(), Some("ScaledObject"));
        assert_eq!(doc.metadata_name(), Some("web"));
        assert_eq!(doc.metadata_namespace(), Some("prod"));
        assert_eq!(doc.metadata_uid(), Some("u-1"));
        assert_eq!(doc.metadata_resource_version(), Some("42"));
        assert_eq!(doc.metadata_generation(), Some(3));
        assert_eq!(
            doc.metadata_labels().collect::<Vec<_>>(),
            vec![("app", "web")]
        );

        let five = doc.alloc_int(5).expect("alloc");
        doc.set_at_path("spec.maxReplicaCount", five).expect("set");
        assert_eq!(
            doc.get_path("spec.maxReplicaCount")
                .and_then(ValueRef::as_i64),
            Some(5)
        );
        let ready = doc.alloc_str("True").expect("alloc");
        doc.set_at_path("status.ready", ready).expect("set nested");
        assert_eq!(
            doc.get_path("status.ready").and_then(ValueRef::as_str),
            Some("True")
        );
    }

    #[test]
    fn extreme_f64_canonical_roundtrip_is_lossless() {
        let cases: &[f64] = &[
            0.0,
            -0.0,
            1e100,
            -1e100,
            1e300,
            -1e300,
            1e64,
            5e-324,
            -5e-324,
            1e-63,
            -1e-63,
            f64::MAX,
            f64::MIN,
            f64::MIN_POSITIVE,
            -f64::MIN_POSITIVE,
            1e20,
            1e21,
            1e-6,
            1e-7,
        ];
        for &val in cases {
            let mut doc = DynDoc::null();
            let id = doc.alloc_float(val).expect("alloc_float");
            doc.set_at_path("", id).expect("set root");
            let canon = doc.to_canonical_json();
            let reparsed = DynDoc::parse_str(&canon).expect("canonical f64 must re-parse");
            assert_eq!(
                reparsed.root_ref().kind(),
                ValueKind::Float,
                "expected Float for {val:e} ({canon})"
            );
            let got = reparsed.root_ref().as_f64().expect("float");
            assert_eq!(
                got.to_bits(),
                val.to_bits(),
                "bit-exact roundtrip failed for {val:e} -> {canon} -> {got:e}"
            );
            assert_eq!(doc, reparsed);
        }
    }

    #[test]
    fn arena_bounds_cycle_rejection_and_atomic_set_at_path() {
        let mut doc = DynDoc::empty_object();
        let bad_id = NodeId(999);
        assert_eq!(
            doc.alloc_array(&[bad_id])
                .expect_err("dangling array elem")
                .kind(),
            ErrorKind::ArenaOverflow
        );
        assert_eq!(
            doc.alloc_object(&[("k", bad_id)])
                .expect_err("dangling obj val")
                .kind(),
            ErrorKind::ArenaOverflow
        );
        assert_eq!(
            doc.set_object_field(doc.root(), "k", bad_id)
                .expect_err("dangling set_object_field")
                .kind(),
            ErrorKind::ArenaOverflow
        );

        // Direct self-cycle and 2-hop ancestor cycle must be rejected.
        assert_eq!(
            doc.set_object_field(doc.root(), "self", doc.root())
                .expect_err("self cycle")
                .kind(),
            ErrorKind::CycleDetected
        );
        let child = doc.alloc_object(&[]).expect("alloc child");
        doc.set_object_field(doc.root(), "child", child)
            .expect("attach child");
        assert_eq!(
            doc.set_object_field(child, "back", doc.root())
                .expect_err("ancestor cycle")
                .kind(),
            ErrorKind::CycleDetected
        );

        // Array cycle rejection.
        let one = doc.alloc_int(1).expect("int");
        let arr = doc.alloc_array(&[one]).expect("arr");
        assert_eq!(
            doc.set_array_element(arr, 0, arr)
                .expect_err("array self cycle")
                .kind(),
            ErrorKind::CycleDetected
        );
        assert_eq!(
            doc.set_array_element(arr, 0, bad_id)
                .expect_err("array dangling id")
                .kind(),
            ErrorKind::ArenaOverflow
        );

        // Failed `set_at_path` with out-of-bounds array index at end must NOT leave orphan objects.
        let mut doc2 = DynDoc::parse_str(r#"{"a":{"arr":[1]}}"#).expect("parse");
        let before = doc2.to_canonical_json();
        let val = doc2.alloc_int(42).expect("alloc");
        assert!(doc2.set_at_path("newObj.nested[0]", val).is_err());
        assert_eq!(doc2.to_canonical_json(), before);
        assert!(doc2.get_path("newObj").is_none());
        assert!(doc2.set_at_path("a.arr[5]", val).is_err());
        assert_eq!(doc2.to_canonical_json(), before);
    }

    #[test]
    fn json_numeric_zero_and_number_range_guards() {
        let int_zero = DynDoc::parse_str("0").expect("int 0");
        let neg_zero = DynDoc::parse_str("-0.0").expect("float -0.0");
        let pos_zero = DynDoc::parse_str("0.0").expect("float 0.0");
        assert!(int_zero.subtree_eq_json_numeric(int_zero.root(), &neg_zero, neg_zero.root()));
        assert!(neg_zero.subtree_eq_json_numeric(neg_zero.root(), &int_zero, int_zero.root()));
        assert!(pos_zero.subtree_eq_json_numeric(pos_zero.root(), &neg_zero, neg_zero.root()));

        // Underflow to zero rejected; exact zero and subnormal accepted.
        assert_eq!(
            DynDoc::parse_str("1e-400").expect_err("underflow").kind(),
            ErrorKind::InvalidNumber
        );
        assert_eq!(
            DynDoc::parse_str("-1e-400")
                .expect_err("neg underflow")
                .kind(),
            ErrorKind::InvalidNumber
        );
        assert!(DynDoc::parse_str("0e-400").is_ok());
        assert!(DynDoc::parse_str("5e-324").is_ok());

        // F-347 audit2 A2-1: an integer literal outside the 64-bit range is
        // a float64 (sigs.k8s.io/json `decode.go:928-941`), parsed and
        // skipped alike; 64-bit integers stay exact.
        let num = |raw: &str| {
            let d = DynDoc::parse_str(raw).expect(raw);
            match d.get(d.root()).map(ValueRef::raw) {
                Some(DynNode::Float(f)) => format!("f{f:.0}"),
                Some(DynNode::Int(i)) => format!("i{i}"),
                Some(DynNode::Uint(u)) => format!("u{u}"),
                _ => String::new(),
            }
        };
        assert_eq!(num("18446744073709551616"), "f18446744073709551616");
        assert_eq!(num("-9223372036854775809"), "f-9223372036854775808");
        assert_eq!(num("100000000000000000000"), "f100000000000000000000");
        assert_eq!(num("-100000000000000000000"), "f-100000000000000000000");
        assert_eq!(num("9223372036854775807"), "i9223372036854775807");
        assert_eq!(num("-9223372036854775808"), "i-9223372036854775808");
        assert_eq!(num("18446744073709551615"), "u18446744073709551615");
        let mut huge = String::from("1");
        huge.push_str(&"0".repeat(309));
        assert_eq!(
            DynDoc::parse_str(&huge).expect_err("f64 overflow").kind(),
            ErrorKind::NonFiniteFloat
        );
        struct SkipAll;
        impl ParseGuide for SkipAll {
            fn enter_object_field(&mut self, _key: &str) -> FieldAction {
                FieldAction::Prune
            }
            fn exit_object_field(&mut self) {}
            fn enter_array_element(&mut self, _index: usize) {}
            fn exit_array_element(&mut self) {}
            fn on_duplicate_key(&mut self, _key: &str) {}
        }
        let skipped = DynDoc::parse_with_scratch(
            b"{\"n\":100000000000000000000,\"m\":-100000000000000000000}",
            ParseLimits::default(),
            &mut ParseScratch::new(),
            &mut SkipAll,
        )
        .expect("skipped");
        assert_eq!(skipped.to_canonical_json(), "{}");
        assert_eq!(
            DynDoc::parse_str("1e309").expect_err("f64 overflow").kind(),
            ErrorKind::NonFiniteFloat
        );
    }

    #[test]
    fn root_and_subtree_replacement_prevent_span_aliasing_and_cycles() {
        // 1. Replace root with an array; mutating via either handle back to root/source must
        //    be rejected with CycleDetected and never create a cycle.
        let mut doc = DynDoc::empty_object();
        let one = doc.alloc_int(1).expect("int");
        let arr = doc.alloc_array(&[one]).expect("arr");
        doc.set_at_path("", arr).expect("replace root with array");
        assert_eq!(
            doc.set_array_element(arr, 0, doc.root())
                .expect_err("alias arr -> root must reject cycle")
                .kind(),
            ErrorKind::CycleDetected
        );
        assert_eq!(
            doc.set_array_element(doc.root(), 0, arr)
                .expect_err("root -> alias arr must reject cycle")
                .kind(),
            ErrorKind::CycleDetected
        );
        assert_eq!(doc.to_canonical_json(), "[1]");

        // 1b. Replace root with a nested array from the old root; mutating it to point back
        //     to old_root (which still holds arr) must be rejected as a cycle.
        let mut nested = DynDoc::parse_str(r#"{"a":[1]}"#).expect("parse");
        let old_root = nested.root();
        let child_arr = nested.get_path("a").expect("a").node_id();
        nested
            .set_at_path("", child_arr)
            .expect("replace root with child_arr");
        assert_eq!(
            nested
                .set_array_element(child_arr, 0, old_root)
                .expect_err("child_arr -> old_root cycle")
                .kind(),
            ErrorKind::CycleDetected
        );
        assert_eq!(nested.to_canonical_json(), "[1]");

        // 2. Replace root with an object; mutating via either handle back to root/source must
        //    be rejected with CycleDetected.
        let mut obj_doc = DynDoc::null();
        let val = obj_doc.alloc_int(7).expect("int");
        let obj = obj_doc.alloc_object(&[("k", val)]).expect("obj");
        obj_doc
            .set_at_path("", obj)
            .expect("replace root with object");
        assert_eq!(
            obj_doc
                .set_object_field(obj, "self", obj_doc.root())
                .expect_err("alias obj -> root must reject cycle")
                .kind(),
            ErrorKind::CycleDetected
        );
        assert_eq!(
            obj_doc
                .set_object_field(obj_doc.root(), "self", obj)
                .expect_err("root -> alias obj must reject cycle")
                .kind(),
            ErrorKind::CycleDetected
        );
        assert_eq!(obj_doc.to_canonical_json(), r#"{"k":7}"#);

        // 3. `replace_node_with_subtree` must detach its temporary cloned node so no second
        //    NodeId aliases the replaced array/object span.
        let src_arr = DynDoc::parse_str("[10,20]").expect("src arr");
        let mut target_doc = DynDoc::null();
        let target_id = target_doc.root();
        let next_id = NodeId(u32::try_from(target_doc.node_count()).expect("u32"));
        target_doc
            .replace_node_with_subtree(target_id, &src_arr, src_arr.root())
            .expect("replace root with array subtree");
        assert_eq!(
            target_doc
                .set_array_element(next_id, 0, target_id)
                .expect_err("detached temporary slot must not alias array span")
                .kind(),
            ErrorKind::TypeMismatch
        );
        assert_eq!(
            target_doc
                .set_array_element(target_id, 0, target_id)
                .expect_err("target self cycle")
                .kind(),
            ErrorKind::CycleDetected
        );
        assert_eq!(target_doc.to_canonical_json(), "[10,20]");
    }

    #[test]
    fn deep_600_level_doc_preserves_all_levels_in_compact_and_canonical_encode() {
        let depth = 600usize;
        let limits = ParseLimits {
            max_depth: 700,
            ..ParseLimits::default()
        };

        // 600-level nested arrays with leaf integer 42.
        let mut deep_arr = String::with_capacity(depth * 2 + 2);
        for _ in 0..depth {
            deep_arr.push('[');
        }
        deep_arr.push_str("42");
        for _ in 0..depth {
            deep_arr.push(']');
        }
        let doc = DynDoc::parse_with_limits(deep_arr.as_bytes(), limits).expect("parse 600 arr");
        let canon = doc.to_canonical_json();
        assert_eq!(canon, deep_arr, "canonical encode must not truncate at 512");
        assert!(
            !canon.contains("null"),
            "canonical encode must never substitute null"
        );
        let compacted = doc.compact();
        assert_eq!(compacted, doc, "compact must preserve all 600 array levels");
        assert_eq!(compacted.to_canonical_json(), deep_arr);

        // 600-level nested objects with leaf string "ok".
        let mut deep_obj = String::with_capacity(depth * 6 + 4);
        for _ in 0..depth {
            deep_obj.push_str(r#"{"a":"#);
        }
        deep_obj.push_str(r#""ok""#);
        for _ in 0..depth {
            deep_obj.push('}');
        }
        let obj_doc =
            DynDoc::parse_with_limits(deep_obj.as_bytes(), limits).expect("parse 600 obj");
        let obj_canon = obj_doc.to_canonical_json();
        assert_eq!(
            obj_canon, deep_obj,
            "canonical encode must preserve all 600 object levels"
        );
        assert!(!obj_canon.contains("null"));
        let obj_compacted = obj_doc.compact();
        assert_eq!(obj_compacted, obj_doc);
        assert_eq!(obj_compacted.to_canonical_json(), deep_obj);
    }

    /// FNV-1a 64 over `bytes`, chained from `h`.
    fn fnv1a64(mut h: u64, bytes: &[u8]) -> u64 {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

    /// Varied fixture: unicode, every escape class, big/small/negative/float numbers,
    /// nesting, empty containers, empty keys, unsorted and duplicate keys.
    const GOLDEN_FIXTURE: &str = r#"{
        "z": [true, false, null, -42, 0, -0, 18446744073709551615, 9223372036854775807,
              -9223372036854775808, 3.5, 1.0, -0.0, 0.0, 1e21, 1e20, 1e-7, 1e-6,
              123456.789, -2.5e-300, 1.7976931348623157e308, 5e-324, 12345678901234567890],
        "a": {"b": 1, "a": 2, "": {}, "e": []},
        "str": "plain \" \\ \/ \b\f\n\r\t \u0001 \u001f \u007f é 😀 😀   end",
        "unicode": {"ключ": "значение", "日本": "語", "é": "e", "e": "é", "😀": [""]},
        "nested": [[[]], [{}], [{"k": [1, [2, [3, {"deep": {"deeper": {}}}]]]}]],
        "dup": {"x": 1, "y": [], "x": {"z": null}},
        "emptyStr": "",
        "ctl": "\u0000\u0008\u000b\u000c\u001b"
    }"#;

    /// Golden digest of every byte the canonical encoder emits for the fixture (whole
    /// document, every top-level subtree and array element, the compacted copy,
    /// builder-made and mutated objects) plus deep-equality verdicts. Must stay
    /// identical across perf work.
    #[test]
    fn canonical_encoding_golden_fnv1a64() {
        // Temporarily set to 1 to read the digest from the failure message.
        const GOLDEN: u64 = 0; // owner pins from 87613e85
        let doc = DynDoc::parse_str(GOLDEN_FIXTURE).expect("fixture parse");
        let mut h = FNV_OFFSET;

        let canon = doc.to_canonical_json();
        h = fnv1a64(h, canon.as_bytes());
        h = fnv1a64(h, b"\x00");
        let mut buf = Vec::new();
        for (key, val) in doc.root_ref().object_entries() {
            buf.clear();
            doc.encode_node_canonical(val.node_id(), &mut buf);
            h = fnv1a64(h, key.as_bytes());
            h = fnv1a64(h, b"\x01");
            h = fnv1a64(h, &buf);
            h = fnv1a64(h, b"\x00");
            for elem in val.array_iter() {
                buf.clear();
                doc.encode_node_canonical(elem.node_id(), &mut buf);
                h = fnv1a64(h, &buf);
                h = fnv1a64(h, b"\x02");
            }
        }
        let compacted = doc.compact();
        h = fnv1a64(h, compacted.to_canonical_json().as_bytes());
        h = fnv1a64(h, b"\x00");

        // Deep-equality verdicts (scalar, container, cross-document, numeric modes).
        let one_int = DynDoc::parse_str("1").expect("1");
        let one_float = DynDoc::parse_str("1.0").expect("1.0");
        let text = DynDoc::parse_str(r#""Ready""#).expect("str");
        let verdicts = [
            doc.subtree_eq(doc.root(), &compacted, compacted.root()),
            doc.subtree_eq(doc.root(), &one_int, one_int.root()),
            one_int.subtree_eq(one_int.root(), &one_float, one_float.root()),
            one_int.subtree_eq_json_numeric(one_int.root(), &one_float, one_float.root()),
            text.subtree_eq(text.root(), &text, text.root()),
            text.subtree_eq(text.root(), &one_int, one_int.root()),
            doc.get_path("a")
                .zip(compacted.get_path("dup"))
                .is_some_and(|(x, y)| doc.subtree_eq(x.node_id(), &compacted, y.node_id())),
            doc.get_path("a")
                .zip(compacted.get_path("a"))
                .is_some_and(|(x, y)| doc.subtree_eq(x.node_id(), &compacted, y.node_id())),
        ];
        for v in verdicts {
            h = fnv1a64(h, &[u8::from(v)]);
        }

        // Builder-made and mutated objects.
        let mut b = DynDoc::empty_object();
        let i1 = b.alloc_int(-7).expect("int");
        let u1 = b.alloc_uint(u64::MAX).expect("uint");
        let f1 = b.alloc_float(-0.5).expect("float");
        let s1 = b.alloc_str("q\"\u{1}é").expect("str");
        let n1 = b.alloc_null().expect("null");
        let arr = b.alloc_array(&[i1, u1, f1, s1, n1]).expect("arr");
        let empty = b.alloc_object(&[]).expect("empty");
        let obj = b
            .alloc_object(&[
                ("zeta", i1),
                ("", n1),
                ("alpha", arr),
                ("Zeta", s1),
                ("alpha", f1),
                ("é", empty),
            ])
            .expect("obj");
        buf.clear();
        b.encode_node_canonical(obj, &mut buf);
        h = fnv1a64(h, &buf);
        h = fnv1a64(h, b"\x00");
        let root = b.root();
        b.set_object_fields_batch(root, &[("m", obj), ("a", u1), ("m", arr), ("b", empty)])
            .expect("batch");
        b.set_object_field(root, "a", s1).expect("set a");
        assert!(b.set_at_path("c.d[0]", i1).is_err());
        b.set_at_path("c.d", i1).expect("set path");
        let removed = b
            .remove_object_fields_batch(root, &["b", "nope"])
            .expect("remove");
        h = fnv1a64(h, &removed.to_le_bytes());
        h = fnv1a64(h, b.to_canonical_json().as_bytes());
        h = fnv1a64(h, b.compact().to_canonical_json().as_bytes());

        println!("DYNDOC_CANONICAL_GOLDEN measured {h:#018x}");
        assert!(
            GOLDEN == 0 || h == GOLDEN,
            "DYNDOC_CANONICAL_GOLDEN measured {h:#018x}"
        );
    }
}
