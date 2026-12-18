//! Flat-arena dynamic document (`DynDoc`), read API, and direct builder API.

use crate::error::{Error, ErrorKind, err_cold};
use crate::scratch::{reset_string, reset_vec};

/// Index of a node in a [`DynDoc`] arena.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NodeId(pub u32);

impl NodeId {
    /// Creates a node identifier from its raw arena index.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw arena index.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.0
    }
}

/// Byte range in the contiguous UTF-8 string arena of a [`DynDoc`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct StrSpan {
    /// Starting byte offset in `DynDoc::strings`.
    pub start: u32,
    /// Byte length of the UTF-8 substring.
    pub len: u32,
}

impl StrSpan {
    /// Returns an empty span at byte offset zero.
    #[must_use]
    pub const fn empty() -> Self {
        Self { start: 0, len: 0 }
    }

    /// Converts the span into `(start, len)` byte indices.
    #[must_use]
    pub fn as_range(self) -> (usize, usize) {
        (
            usize::try_from(self.start).unwrap_or(usize::MAX),
            usize::try_from(self.len).unwrap_or(usize::MAX),
        )
    }
}

/// A single dynamic JSON-like value stored in a flat arena.
#[derive(Copy, Clone, Debug)]
pub enum DynNode {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// IEEE-754 double-precision float.
    Float(f64),
    /// UTF-8 string span into the string arena.
    Str(StrSpan),
    /// Array slice `[start, start + len)` into [`DynDoc::items`].
    Array {
        /// Starting index into [`DynDoc::items`].
        start: u32,
        /// Number of item node IDs.
        len: u32,
    },
    /// Object slice `[start, start + len)` into [`DynDoc::entries`], sorted by key.
    Object {
        /// Starting index into [`DynDoc::entries`].
        start: u32,
        /// Number of key/value entries.
        len: u32,
    },
}

const _: () = assert!(core::mem::size_of::<DynNode>() <= 16);

/// One key/value entry of an object node.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct ObjectEntry {
    /// Key span into [`DynDoc::strings`].
    pub key: StrSpan,
    /// Value node identifier.
    pub val: NodeId,
}

const _: () = assert!(core::mem::size_of::<ObjectEntry>() <= 16);

/// One step in a path traversal over arrays and objects.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum PathSegment<'a> {
    /// Select an object field by key.
    Field(&'a str),
    /// Select an array element by index.
    Index(usize),
}

/// Flat-arena dynamic document with sorted object entries and a contiguous string arena.
#[derive(Debug)]
pub struct DynDoc {
    /// Root node identifier.
    pub root: NodeId,
    /// Flat node arena.
    pub nodes: Vec<DynNode>,
    /// Flat object-entry arena; every object slice is sorted lexicographically by key.
    pub entries: Vec<ObjectEntry>,
    /// Flat array-item arena.
    pub items: Vec<NodeId>,
    /// Contiguous UTF-8 string arena addressed by [`StrSpan`].
    pub strings: String,
}

impl Default for DynDoc {
    fn default() -> Self {
        Self::new_null()
    }
}

impl DynDoc {
    /// Creates a document containing a single root [`DynNode::Null`].
    #[must_use]
    pub fn new_null() -> Self {
        let mut doc = Self {
            root: NodeId(0),
            nodes: Vec::new(),
            entries: Vec::new(),
            items: Vec::new(),
            strings: String::new(),
        };
        doc.nodes.push(DynNode::Null);
        doc
    }

    /// Clears the arena back to a single root [`DynNode::Null`], retaining capacities up to 64 KiB.
    pub fn clear(&mut self) {
        self.clear_arena();
        self.nodes.push(DynNode::Null);
    }

    /// Creates a builder that appends directly to this document's arena.
    pub fn builder(&mut self) -> DocBuilder<'_> {
        DocBuilder::new(self)
    }

    /// Clears all arena storage while retaining and shrinking capacities like [`Self::clear`].
    pub(crate) fn clear_arena(&mut self) {
        reset_vec(&mut self.nodes);
        reset_vec(&mut self.entries);
        reset_vec(&mut self.items);
        reset_string(&mut self.strings);
        self.root = NodeId(0);
    }

    /// Returns the root node identifier.
    #[must_use]
    pub fn root(&self) -> NodeId {
        self.root
    }

    /// Returns the node stored at `id`, or `None` when the identifier is out of bounds.
    #[must_use]
    pub fn node(&self, id: NodeId) -> Option<&DynNode> {
        let index = usize::try_from(id.0).ok()?;
        self.nodes.get(index)
    }

    /// Returns `true` when `id` resolves to [`DynNode::Null`].
    #[must_use]
    pub fn is_null(&self, id: NodeId) -> bool {
        matches!(self.node(id), Some(DynNode::Null))
    }

    /// Returns the boolean value at `id`.
    #[must_use]
    pub fn as_bool(&self, id: NodeId) -> Option<bool> {
        match self.node(id) {
            Some(DynNode::Bool(value)) => Some(*value),
            _ => None,
        }
    }

    /// Returns the integer value at `id`.
    #[must_use]
    pub fn as_i64(&self, id: NodeId) -> Option<i64> {
        match self.node(id) {
            Some(DynNode::Int(value)) => Some(*value),
            _ => None,
        }
    }

    /// Returns the numeric value at `id` as `f64`, converting integer nodes when needed.
    #[must_use]
    pub fn as_f64(&self, id: NodeId) -> Option<f64> {
        match self.node(id) {
            Some(DynNode::Float(value)) => Some(*value),
            Some(DynNode::Int(value)) => Some(*value as f64),
            _ => None,
        }
    }

    /// Returns the string slice at `id` when it is a string node.
    #[must_use]
    pub fn as_str(&self, id: NodeId) -> Option<&str> {
        match self.node(id) {
            Some(DynNode::Str(span)) => self.try_str_span(*span),
            _ => None,
        }
    }

    /// Resolves a string span into the string arena, returning `""` when invalid.
    #[must_use]
    pub fn str_span(&self, span: StrSpan) -> &str {
        self.try_str_span(span).unwrap_or("")
    }

    /// Resolves a string span into the string arena, returning `None` when out of bounds.
    #[must_use]
    pub fn try_str_span(&self, span: StrSpan) -> Option<&str> {
        let start = usize::try_from(span.start).ok()?;
        let len = usize::try_from(span.len).ok()?;
        let end = start.checked_add(len)?;
        self.strings.get(start..end)
    }

    /// Returns the item slice of an array node.
    #[must_use]
    pub fn array(&self, id: NodeId) -> Option<&[NodeId]> {
        let Some(DynNode::Array { start, len }) = self.node(id).copied() else {
            return None;
        };
        let start = usize::try_from(start).ok()?;
        let len = usize::try_from(len).ok()?;
        let end = start.checked_add(len)?;
        self.items.get(start..end)
    }

    /// Returns the sorted entry slice of an object node.
    #[must_use]
    pub fn object(&self, id: NodeId) -> Option<&[ObjectEntry]> {
        let Some(DynNode::Object { start, len }) = self.node(id).copied() else {
            return None;
        };
        let start = usize::try_from(start).ok()?;
        let len = usize::try_from(len).ok()?;
        let end = start.checked_add(len)?;
        self.entries.get(start..end)
    }

    /// Returns the key string referenced by an object entry.
    #[must_use]
    pub fn entry_key(&self, entry: &ObjectEntry) -> &str {
        self.str_span(entry.key)
    }

    /// Looks up an object field in `O(log k)` time using binary search.
    #[must_use]
    pub fn get_field(&self, obj: NodeId, key: &str) -> Option<NodeId> {
        let entries = self.object(obj)?;
        let index = entries
            .binary_search_by(|entry| self.entry_key(entry).cmp(key))
            .ok()?;
        entries.get(index).map(|entry| entry.val)
    }

    /// Traverses a sequence of object fields and array indices starting at `from`.
    #[must_use]
    pub fn get_path(&self, from: NodeId, path: &[PathSegment<'_>]) -> Option<NodeId> {
        let mut current = from;
        for segment in path {
            current = match *segment {
                PathSegment::Field(key) => self.get_field(current, key)?,
                PathSegment::Index(index) => self.array(current)?.get(index).copied()?,
            };
        }
        Some(current)
    }

    /// Structural equality between the roots of two documents.
    #[must_use]
    pub fn doc_eq(&self, other: &DynDoc) -> bool {
        self.node_eq(self.root, other, other.root)
    }

    /// Iterative structural equality between a node in `self` and a node in `other`.
    #[must_use]
    pub fn node_eq(&self, a: NodeId, other: &DynDoc, b: NodeId) -> bool {
        let mut stack = vec![(a, b)];
        while let Some((left_id, right_id)) = stack.pop() {
            let (Some(left), Some(right)) = (self.node(left_id), other.node(right_id)) else {
                return false;
            };
            match (*left, *right) {
                (DynNode::Null, DynNode::Null) => {}
                (DynNode::Bool(x), DynNode::Bool(y)) if x == y => {}
                (DynNode::Int(x), DynNode::Int(y)) if x == y => {}
                (DynNode::Float(x), DynNode::Float(y)) if x.to_bits() == y.to_bits() => {}
                (DynNode::Str(x), DynNode::Str(y)) => {
                    if self.str_span(x) != other.str_span(y) {
                        return false;
                    }
                }
                (DynNode::Array { .. }, DynNode::Array { .. }) => {
                    let (Some(xs), Some(ys)) = (self.array(left_id), other.array(right_id)) else {
                        return false;
                    };
                    if xs.len() != ys.len() {
                        return false;
                    }
                    for (&x, &y) in xs.iter().zip(ys) {
                        stack.push((x, y));
                    }
                }
                (DynNode::Object { .. }, DynNode::Object { .. }) => {
                    let (Some(xs), Some(ys)) = (self.object(left_id), other.object(right_id))
                    else {
                        return false;
                    };
                    if xs.len() != ys.len() {
                        return false;
                    }
                    for (x, y) in xs.iter().zip(ys) {
                        if self.entry_key(x) != other.entry_key(y) {
                            return false;
                        }
                        stack.push((x.val, y.val));
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

fn to_u32_or_max(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn span_str(strings: &str, span: StrSpan) -> &str {
    let Ok(start) = usize::try_from(span.start) else {
        return "";
    };
    let Ok(len) = usize::try_from(span.len) else {
        return "";
    };
    let Some(end) = start.checked_add(len) else {
        return "";
    };
    strings.get(start..end).unwrap_or("")
}

/// Direct arena builder borrowing an existing [`DynDoc`].
#[derive(Debug)]
pub struct DocBuilder<'a> {
    doc: &'a mut DynDoc,
    reject_duplicate_keys: bool,
}

impl<'a> DocBuilder<'a> {
    /// Creates a builder that appends nodes to `doc` (last-wins on duplicate object keys).
    pub fn new(doc: &'a mut DynDoc) -> Self {
        Self {
            doc,
            reject_duplicate_keys: false,
        }
    }

    /// Creates a builder with explicit duplicate-key handling for [`Self::push_object`].
    pub fn with_reject_duplicate_keys(doc: &'a mut DynDoc, reject_duplicate_keys: bool) -> Self {
        Self {
            doc,
            reject_duplicate_keys,
        }
    }

    /// Updates duplicate-key rejection policy for subsequent [`Self::push_object`] calls.
    pub fn set_reject_duplicate_keys(&mut self, reject: bool) {
        self.reject_duplicate_keys = reject;
    }

    /// Immutable access to the underlying document being built.
    #[must_use]
    pub fn doc(&self) -> &DynDoc {
        self.doc
    }

    fn push_node(&mut self, node: DynNode) -> NodeId {
        let id = NodeId(to_u32_or_max(self.doc.nodes.len()));
        self.doc.nodes.push(node);
        id
    }

    /// Appends a [`DynNode::Null`] node.
    pub fn push_null(&mut self) -> NodeId {
        self.push_node(DynNode::Null)
    }

    /// Appends a boolean node.
    pub fn push_bool(&mut self, value: bool) -> NodeId {
        self.push_node(DynNode::Bool(value))
    }

    /// Appends a signed 64-bit integer node.
    pub fn push_i64(&mut self, value: i64) -> NodeId {
        self.push_node(DynNode::Int(value))
    }

    /// Appends a double-precision float node.
    pub fn push_f64(&mut self, value: f64) -> NodeId {
        self.push_node(DynNode::Float(value))
    }

    /// Appends a string node, copying `value` into the string arena.
    pub fn push_str(&mut self, value: &str) -> NodeId {
        let start = to_u32_or_max(self.doc.strings.len());
        self.doc.strings.push_str(value);
        let len = to_u32_or_max(value.len());
        self.push_node(DynNode::Str(StrSpan { start, len }))
    }

    /// Appends an array node referencing the given item IDs in order.
    pub fn push_array(&mut self, items: &[NodeId]) -> NodeId {
        let start = to_u32_or_max(self.doc.items.len());
        self.doc.items.extend_from_slice(items);
        let len = to_u32_or_max(items.len());
        self.push_node(DynNode::Array { start, len })
    }

    /// Appends a sorted object node (`O(k^2)` insertion dedup, zero heap allocation).
    ///
    /// Duplicate keys keep the last value unless duplicate rejection is enabled, in which
    /// case [`ErrorKind::DuplicateKey`] is returned before the arena is mutated.
    ///
    /// # Errors
    /// Returns a cold [`Error`] when duplicate keys are rejected and the input repeats a key.
    pub fn push_object(&mut self, entries: &[(&str, NodeId)]) -> Result<NodeId, Error> {
        if self.reject_duplicate_keys {
            for (index, &(key, _)) in entries.iter().enumerate() {
                for &(other, _) in entries.iter().skip(index.saturating_add(1)) {
                    if key == other {
                        return Err(err_cold(
                            ErrorKind::DuplicateKey,
                            index,
                            format!("duplicate object key `{key}`"),
                        ));
                    }
                }
            }
        }
        let start = self.doc.entries.len();
        {
            let doc = &mut *self.doc;
            for &(key, value) in entries {
                let span_start = to_u32_or_max(doc.strings.len());
                doc.strings.push_str(key);
                let span = StrSpan {
                    start: span_start,
                    len: to_u32_or_max(key.len()),
                };
                let mut found = None;
                for (index, existing) in doc.entries.iter().enumerate().skip(start) {
                    if span_str(&doc.strings, existing.key) == key {
                        found = Some(index);
                        break;
                    }
                }
                if let Some(index) = found {
                    if let Some(existing) = doc.entries.get_mut(index) {
                        existing.val = value;
                    }
                } else {
                    doc.entries.push(ObjectEntry {
                        key: span,
                        val: value,
                    });
                }
            }
            let strings: &str = &doc.strings;
            if let Some(slice) = doc.entries.get_mut(start..) {
                slice.sort_unstable_by(|left, right| {
                    span_str(strings, left.key).cmp(span_str(strings, right.key))
                });
            }
        }
        let len = self.doc.entries.len().saturating_sub(start);
        let id = self.push_node(DynNode::Object {
            start: to_u32_or_max(start),
            len: to_u32_or_max(len),
        });
        Ok(id)
    }

    /// Sets the document root node identifier.
    pub fn set_root(&mut self, id: NodeId) {
        self.doc.root = id;
    }

    /// Iteratively copies a subtree from `src` into this builder's document.
    ///
    /// Invalid source node IDs copy as [`DynNode::Null`] rather than panicking.
    #[must_use]
    pub fn copy_subtree(&mut self, src: &DynDoc, source: NodeId) -> NodeId {
        let mut tasks = vec![CopyTask::Visit(source)];
        let mut results: Vec<NodeId> = Vec::new();
        let mut pairs: Vec<(&str, NodeId)> = Vec::new();
        while let Some(task) = tasks.pop() {
            match task {
                CopyTask::Visit(src_id) => {
                    let Some(node) = src.node(src_id).copied() else {
                        let id = self.push_null();
                        results.push(id);
                        continue;
                    };
                    match node {
                        DynNode::Null => {
                            let id = self.push_null();
                            results.push(id);
                        }
                        DynNode::Bool(value) => {
                            let id = self.push_bool(value);
                            results.push(id);
                        }
                        DynNode::Int(value) => {
                            let id = self.push_i64(value);
                            results.push(id);
                        }
                        DynNode::Float(value) => {
                            let id = self.push_f64(value);
                            results.push(id);
                        }
                        DynNode::Str(span) => {
                            let id = self.push_str(src.str_span(span));
                            results.push(id);
                        }
                        DynNode::Array { .. } => {
                            let Some(items) = src.array(src_id) else {
                                let id = self.push_null();
                                results.push(id);
                                continue;
                            };
                            tasks.push(CopyTask::BuildArray { len: items.len() });
                            for &child in items.iter().rev() {
                                tasks.push(CopyTask::Visit(child));
                            }
                        }
                        DynNode::Object { .. } => {
                            let Some(entries) = src.object(src_id) else {
                                let id = self.push_null();
                                results.push(id);
                                continue;
                            };
                            tasks.push(CopyTask::BuildObject { src_id });
                            for entry in entries.iter().rev() {
                                tasks.push(CopyTask::Visit(entry.val));
                            }
                        }
                    }
                }
                CopyTask::BuildArray { len } => {
                    let Some(start) = results.len().checked_sub(len) else {
                        let id = self.push_null();
                        results.push(id);
                        continue;
                    };
                    let Some(ids) = results.get(start..) else {
                        let id = self.push_null();
                        results.push(id);
                        continue;
                    };
                    let id = self.push_array(ids);
                    results.truncate(start);
                    results.push(id);
                }
                CopyTask::BuildObject { src_id } => {
                    let Some(entries) = src.object(src_id) else {
                        let id = self.push_null();
                        results.push(id);
                        continue;
                    };
                    let len = entries.len();
                    let Some(start) = results.len().checked_sub(len) else {
                        let id = self.push_null();
                        results.push(id);
                        continue;
                    };
                    pairs.clear();
                    for (entry, &value) in entries.iter().zip(results.get(start..).unwrap_or(&[])) {
                        pairs.push((src.entry_key(entry), value));
                    }
                    let id = match self.push_object(&pairs) {
                        Ok(id) => id,
                        Err(_) => self.push_null(),
                    };
                    results.truncate(start);
                    results.push(id);
                }
            }
        }
        results.last().copied().unwrap_or(NodeId(0))
    }
}

/// Internal copy task for iterative [`DocBuilder::copy_subtree`].
enum CopyTask {
    /// Copy one source node (and schedule container children).
    Visit(NodeId),
    /// Build an array after its `len` copied children are on the result stack.
    BuildArray { len: usize },
    /// Build an object after its copied children are on the result stack.
    BuildObject { src_id: NodeId },
}
