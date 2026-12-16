//! Path parsing, lookup, mutation, and iterative subtree equality for [`crate::DynDoc`].

use crate::error::{Error, ErrorKind, err_cold};
use crate::parser::float_eq_canonical;
use crate::{DynDoc, DynNode, NodeId, ObjectEntry, Span, ValueRef};

/// Single navigation step in a dot/bracket JSON path (e.g., `spec.triggers[0].type`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum PathSegment<'a> {
    /// Object field access.
    Field(&'a str),
    /// Array element index access.
    Index(usize),
}

/// Parses a dot/bracket path such as `"spec.replicas"`, `".spec.triggers[0].type"`,
/// or `"metadata.labels['app.kubernetes.io/name']"`.
pub fn parse_path(path: &str) -> Result<Vec<PathSegment<'_>>, Error> {
    let mut segs = Vec::new();
    let bytes = path.as_bytes();
    let mut pos = 0usize;

    // Optional leading '$' or '.'.
    if bytes.get(pos) == Some(&b'$') {
        pos += 1;
    }
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
    }
    if pos == bytes.len() {
        return Ok(segs);
    }

    while pos < bytes.len() {
        match bytes.get(pos) {
            Some(&b'.') => {
                pos += 1;
                if pos >= bytes.len() {
                    return Err(err_cold(ErrorKind::InvalidPath, "trailing '.' in path"));
                }
            }
            Some(&b'[') => {
                pos += 1;
                let seg = parse_bracket_segment(path, bytes, &mut pos)?;
                segs.push(seg);
            }
            Some(_) => {
                let start = pos;
                while let Some(&b) = bytes.get(pos) {
                    if b == b'.' || b == b'[' {
                        break;
                    }
                    pos += 1;
                }
                let field = path.get(start..pos).unwrap_or("");
                if field.is_empty() {
                    return Err(err_cold(ErrorKind::InvalidPath, "empty field in path"));
                }
                segs.push(PathSegment::Field(field));
            }
            None => break,
        }
    }

    Ok(segs)
}

fn parse_bracket_segment<'a>(
    path: &'a str,
    bytes: &[u8],
    pos: &mut usize,
) -> Result<PathSegment<'a>, Error> {
    match bytes.get(*pos) {
        Some(&quote @ (b'\'' | b'"')) => {
            *pos += 1;
            let start = *pos;
            while let Some(&b) = bytes.get(*pos) {
                if b == quote {
                    let field = path.get(start..*pos).unwrap_or("");
                    *pos += 1;
                    if bytes.get(*pos) != Some(&b']') {
                        return Err(err_cold(
                            ErrorKind::InvalidPath,
                            "expected ']' after quoted key",
                        ));
                    }
                    *pos += 1;
                    return Ok(PathSegment::Field(field));
                }
                *pos += 1;
            }
            Err(err_cold(
                ErrorKind::InvalidPath,
                "unterminated quoted key in path",
            ))
        }
        Some(b'0'..=b'9') => {
            let start = *pos;
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
            let num_str = path.get(start..*pos).unwrap_or("");
            if bytes.get(*pos) != Some(&b']') {
                return Err(err_cold(
                    ErrorKind::InvalidPath,
                    "expected ']' after array index",
                ));
            }
            *pos += 1;
            let idx = num_str.parse::<usize>().map_err(|_err| {
                err_cold(
                    ErrorKind::InvalidPath,
                    "array index overflows usize in path",
                )
            })?;
            Ok(PathSegment::Index(idx))
        }
        _ => Err(err_cold(
            ErrorKind::InvalidPath,
            "invalid bracket segment in path",
        )),
    }
}

/// Navigates from `start` through `segs`, returning the target [`ValueRef`] if present.
pub(crate) fn get_segments<'a>(
    doc: &'a DynDoc,
    start: NodeId,
    segs: &[PathSegment<'_>],
) -> Option<ValueRef<'a>> {
    let mut cur = doc.get(start)?;
    for &seg in segs {
        cur = match seg {
            PathSegment::Field(key) => cur.field(key)?,
            PathSegment::Index(idx) => cur.index(idx)?,
        };
    }
    Some(cur)
}

/// Sets the value at `path` (creating intermediate objects for missing field segments).
///
/// Pre-validates the entire path and checks for arena bounds and cycles before committing
/// any intermediate objects so a failed path never leaves partial orphan objects behind.
pub(crate) fn set_at_path(doc: &mut DynDoc, path: &str, val_id: NodeId) -> Result<(), Error> {
    doc.check_node_id(val_id)?;
    let segs = parse_path(path)?;
    if segs.is_empty() {
        // Re-point the root directly without copying `val_id`'s `DynNode` into another
        // slot, preserving the invariant that no two `NodeId`s ever alias a mutable span.
        doc.root = val_id;
        return Ok(());
    }

    // Phase 1: Validate full path and collect existing ancestors without mutating `doc`.
    let mut ancestors: Vec<NodeId> = Vec::with_capacity(segs.len());
    let mut cur = Some(doc.root);
    ancestors.push(doc.root);
    let last_idx = segs.len() - 1;
    for (i, &seg) in segs.iter().enumerate() {
        match (seg, cur) {
            (PathSegment::Field(key), Some(parent_id)) => {
                if !matches!(doc.node(parent_id), Some(DynNode::Object(_))) {
                    return Err(err_cold(
                        ErrorKind::TypeMismatch,
                        "cannot traverse field on non-object node",
                    ));
                }
                if i < last_idx {
                    if let Some(child) = doc.get(parent_id).and_then(|v| v.field(key)) {
                        let cid = child.node_id();
                        ancestors.push(cid);
                        cur = Some(cid);
                    } else {
                        cur = None;
                    }
                }
            }
            (PathSegment::Field(_), None) => {
                // Intermediate missing object will be created in Phase 2.
            }
            (PathSegment::Index(idx), Some(parent_id)) => {
                let Some(DynNode::Array(span)) = doc.node(parent_id) else {
                    return Err(err_cold(
                        ErrorKind::TypeMismatch,
                        "cannot index non-array node",
                    ));
                };
                if idx >= span.len as usize {
                    return Err(err_index_oob_len(idx, span.len));
                }
                if i < last_idx {
                    let Some(&child_id) = doc.element_slice(span).get(idx) else {
                        return Err(err_index_oob(idx));
                    };
                    ancestors.push(child_id);
                    cur = Some(child_id);
                }
            }
            (PathSegment::Index(idx), None) => {
                return Err(err_index_missing_parent(idx));
            }
        }
    }

    for anc in ancestors {
        doc.check_no_cycle(anc, val_id)?;
    }

    // Phase 2: Commit intermediate objects and leaf assignment.
    let mut cur_id = doc.root;
    for (i, &seg) in segs.iter().enumerate() {
        if i == last_idx {
            return set_leaf_segment(doc, cur_id, seg, val_id);
        }
        cur_id = ensure_intermediate_segment(doc, cur_id, seg)?;
    }
    Ok(())
}

fn set_leaf_segment(
    doc: &mut DynDoc,
    parent: NodeId,
    seg: PathSegment<'_>,
    val_id: NodeId,
) -> Result<(), Error> {
    match seg {
        PathSegment::Field(key) => doc.set_object_field(parent, key, val_id),
        PathSegment::Index(idx) => doc.set_array_element(parent, idx, val_id),
    }
}

fn ensure_intermediate_segment(
    doc: &mut DynDoc,
    parent: NodeId,
    seg: PathSegment<'_>,
) -> Result<NodeId, Error> {
    match seg {
        PathSegment::Field(key) => {
            if let Some(existing) = doc.get(parent).and_then(|v| v.field(key)) {
                return Ok(existing.node_id());
            }
            let child = doc.alloc_object(&[])?;
            doc.set_object_field(parent, key, child)?;
            Ok(child)
        }
        PathSegment::Index(idx) => {
            let Some(existing) = doc.get(parent).and_then(|v| v.index(idx)) else {
                return Err(err_index_oob(idx));
            };
            Ok(existing.node_id())
        }
    }
}

#[cold]
#[inline(never)]
fn err_index_oob_len(idx: usize, len: u32) -> Error {
    err_cold(
        ErrorKind::InvalidPath,
        format!("array index {idx} out of bounds (len {len})"),
    )
}

#[cold]
#[inline(never)]
fn err_index_oob(idx: usize) -> Error {
    err_cold(
        ErrorKind::InvalidPath,
        format!("array index {idx} out of bounds"),
    )
}

#[cold]
#[inline(never)]
fn err_index_missing_parent(idx: usize) -> Error {
    err_cold(
        ErrorKind::InvalidPath,
        format!("array index {idx} cannot traverse missing intermediate object"),
    )
}

/// Strictly iterative deep subtree equality between `doc_a[a]` and `doc_b[b]`.
///
/// When `json_numeric` is `true`, numbers are compared by mathematical value
/// (`Int(1) == Float(1.0)`, `Int(0) == Float(-0.0)`), matching JSON Schema `enum`
/// and `uniqueItems` semantics.
/// When `json_numeric` is `false`, exact node kinds are compared (`Int(1) != Float(1.0)`).
pub(crate) fn subtree_eq(
    doc_a: &DynDoc,
    a: NodeId,
    doc_b: &DynDoc,
    b: NodeId,
    json_numeric: bool,
) -> bool {
    subtree_eq_by(doc_a, a, doc_b, b, |x, y| numbers_eq(x, y, json_numeric))
}

/// Share the iterative structural walk with wire-aware comparisons.
pub(crate) fn subtree_eq_by(
    doc_a: &DynDoc,
    a: NodeId,
    doc_b: &DynDoc,
    b: NodeId,
    equal_numbers: impl Fn(DynNode, DynNode) -> bool,
) -> bool {
    let max_depth = doc_a.nodes.len().min(doc_b.nodes.len());
    // The root pair is compared before touching the work stack, which is allocated
    // (same 16-entry capacity as before) only when a non-empty container pair pushes
    // children: scalar comparisons (schema `enum` candidates, KEP-4008 ratcheting
    // leaves, CEL `==`) and empty containers never allocate.
    let mut stack: Vec<(NodeId, NodeId, usize)> = Vec::new();
    let mut root_pair = Some((a, b, 0usize));

    while let Some((na, nb, depth)) = root_pair.take().or_else(|| stack.pop()) {
        if depth > max_depth {
            return false;
        }
        let (Some(va), Some(vb)) = (doc_a.node(na), doc_b.node(nb)) else {
            return false;
        };
        match (va, vb) {
            (DynNode::Null, DynNode::Null) => {}
            (DynNode::Bool(x), DynNode::Bool(y)) => {
                if x != y {
                    return false;
                }
            }
            (DynNode::String(sa), DynNode::String(sb)) => {
                if doc_a.str_span(sa) != doc_b.str_span(sb) {
                    return false;
                }
            }
            (DynNode::Array(sa), DynNode::Array(sb)) => {
                if sa.len != sb.len {
                    return false;
                }
                let elems_a = doc_a.element_slice(sa);
                let elems_b = doc_b.element_slice(sb);
                if elems_a.len() != elems_b.len() {
                    return false;
                }
                if stack.capacity() == 0 && !elems_a.is_empty() {
                    stack.reserve(16);
                }
                for (&ea, &eb) in elems_a.iter().zip(elems_b.iter()) {
                    stack.push((ea, eb, depth + 1));
                }
            }
            (DynNode::Object(sa), DynNode::Object(sb)) => {
                if sa.len != sb.len {
                    return false;
                }
                let fields_a = doc_a.field_slice(sa);
                let fields_b = doc_b.field_slice(sb);
                if fields_a.len() != fields_b.len() {
                    return false;
                }
                if stack.capacity() == 0 && !fields_a.is_empty() {
                    stack.reserve(16);
                }
                // Object entries are canonically sorted by key, so pairwise comparison is O(k).
                for (fa, fb) in fields_a.iter().zip(fields_b.iter()) {
                    if doc_a.str_span(fa.key) != doc_b.str_span(fb.key) {
                        return false;
                    }
                    stack.push((fa.value, fb.value, depth + 1));
                }
            }
            _ => {
                if !equal_numbers(va, vb) {
                    return false;
                }
            }
        }
    }

    true
}

pub(crate) fn numbers_eq(a: DynNode, b: DynNode, json_numeric: bool) -> bool {
    match (a, b) {
        (DynNode::Int(x), DynNode::Int(y)) => x == y,
        (DynNode::Uint(x), DynNode::Uint(y)) => x == y,
        (DynNode::Int(x), DynNode::Uint(y)) => u64::try_from(x).is_ok_and(|xu| xu == y),
        (DynNode::Uint(x), DynNode::Int(y)) => u64::try_from(y).is_ok_and(|yu| x == yu),
        (DynNode::Float(x), DynNode::Float(y)) => float_eq_canonical(x, y),
        (DynNode::Int(x), DynNode::Float(y)) | (DynNode::Float(y), DynNode::Int(x))
            if json_numeric =>
        {
            int_eq_float(x, y)
        }
        (DynNode::Uint(x), DynNode::Float(y)) | (DynNode::Float(y), DynNode::Uint(x))
            if json_numeric =>
        {
            uint_eq_float(x, y)
        }
        _ => false,
    }
}

#[inline]
fn normalize_zero(f: f64) -> f64 {
    if f.to_bits() == (-0.0f64).to_bits() {
        0.0f64
    } else {
        f
    }
}

/// Exact mathematical equality between an `i64` and a finite `f64` (no precision loss).
fn int_eq_float(i: i64, f: f64) -> bool {
    let f = normalize_zero(f);
    if !f.is_finite() || f.fract().to_bits() != 0 {
        return false;
    }
    // Exact IEEE-754 bit patterns: -2^63 and +2^63.
    const MIN_I64_F64: f64 = f64::from_bits(0xc3e0_0000_0000_0000);
    const MAX_I64_EXCL_F64: f64 = f64::from_bits(0x43e0_0000_0000_0000);
    if !(MIN_I64_F64..MAX_I64_EXCL_F64).contains(&f) {
        return false;
    }
    // f is an exact integer in [i64::MIN, i64::MAX]; converting f -> i64 is lossless.
    #[allow(clippy::cast_possible_truncation)]
    let fi = f as i64;
    fi == i
}

/// Exact mathematical equality between a `u64` and a finite `f64` (no precision loss).
fn uint_eq_float(u: u64, f: f64) -> bool {
    let f = normalize_zero(f);
    if !f.is_finite() || f < 0.0 || f.fract().to_bits() != 0 {
        return false;
    }
    // Exact IEEE-754 bit pattern for 2^64.
    const MAX_U64_EXCL_F64: f64 = f64::from_bits(0x43f0_0000_0000_0000);
    if f >= MAX_U64_EXCL_F64 {
        return false;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let fu = f as u64;
    fu == u
}

enum CloneTask {
    Node {
        src_id: NodeId,
        dst_slot: SlotTarget,
        depth: usize,
    },
    FinishArray {
        src_node: NodeId,
        dst_node: NodeId,
        elem_base: usize,
    },
    FinishObject {
        src_node: NodeId,
        dst_node: NodeId,
        field_base: usize,
    },
}

#[derive(Copy, Clone)]
enum SlotTarget {
    Root,
    ArrayElem,
    ObjectField(crate::StrSpan),
}

struct CloneState {
    stack: Vec<CloneTask>,
    pending_elems: Vec<NodeId>,
    pending_fields: Vec<ObjectEntry>,
    active_bits: Option<Vec<u64>>,
    active_depth: usize,
    root_out: Option<NodeId>,
}

impl CloneState {
    fn is_active(&self, id: NodeId) -> bool {
        if let Some(bits) = self.active_bits.as_deref() {
            let idx = id.as_usize();
            bits.get(idx / 64)
                .is_some_and(|&w| (w & (1u64 << (idx % 64))) != 0)
        } else {
            self.stack.iter().any(|t| match *t {
                CloneTask::FinishArray { src_node, .. }
                | CloneTask::FinishObject { src_node, .. } => src_node == id,
                CloneTask::Node { .. } => false,
            })
        }
    }

    fn mark_active(&mut self, id: NodeId, src_node_count: usize) {
        if self.active_bits.is_none() && self.active_depth >= 64 {
            let mut bits = vec![0u64; src_node_count.div_ceil(64)];
            for task in &self.stack {
                match *task {
                    CloneTask::FinishArray { src_node, .. }
                    | CloneTask::FinishObject { src_node, .. } => {
                        let idx = src_node.as_usize();
                        if let Some(word) = bits.get_mut(idx / 64) {
                            *word |= 1u64 << (idx % 64);
                        }
                    }
                    CloneTask::Node { .. } => {}
                }
            }
            self.active_bits = Some(bits);
        }
        if let Some(bits) = self.active_bits.as_deref_mut() {
            let idx = id.as_usize();
            if let Some(word) = bits.get_mut(idx / 64) {
                *word |= 1u64 << (idx % 64);
            }
        }
        self.active_depth += 1;
    }

    fn clear_active(&mut self, id: NodeId) {
        self.active_depth = self.active_depth.saturating_sub(1);
        if let Some(bits) = self.active_bits.as_deref_mut() {
            let idx = id.as_usize();
            if let Some(word) = bits.get_mut(idx / 64) {
                *word &= !(1u64 << (idx % 64));
            }
        }
    }
}

fn clone_single_node(
    dst: &mut DynDoc,
    src: &DynDoc,
    src_id: NodeId,
    dst_slot: SlotTarget,
    depth: usize,
    state: &mut CloneState,
) -> Result<(), Error> {
    if depth > src.nodes.len() {
        return Err(err_cold(
            ErrorKind::CycleDetected,
            "cyclic subtree cannot be cloned",
        ));
    }
    let node = src
        .node(src_id)
        .ok_or_else(|| err_cold(ErrorKind::ArenaOverflow, "source NodeId invalid"))?;
    if matches!(node, DynNode::Array(_) | DynNode::Object(_)) && state.is_active(src_id) {
        return Err(err_cold(
            ErrorKind::CycleDetected,
            "cyclic subtree cannot be cloned",
        ));
    }
    let dst_id = match node {
        DynNode::Null => dst.alloc_null()?,
        DynNode::Bool(v) => dst.alloc_bool(v)?,
        DynNode::Int(v) => dst.alloc_int(v)?,
        DynNode::Uint(v) => dst.alloc_uint(v)?,
        DynNode::Float(v) => dst.alloc_float(v)?,
        DynNode::String(sp) => dst.alloc_str(src.str_span(sp))?,
        DynNode::Array(_) => dst.push_raw_node(DynNode::Array(Span::EMPTY))?,
        DynNode::Object(_) => dst.push_raw_node(DynNode::Object(Span::EMPTY))?,
    };
    match dst_slot {
        SlotTarget::Root => state.root_out = Some(dst_id),
        SlotTarget::ArrayElem => state.pending_elems.push(dst_id),
        SlotTarget::ObjectField(key) => {
            state
                .pending_fields
                .push(ObjectEntry { key, value: dst_id });
        }
    }
    match node {
        DynNode::Array(sp) => {
            let elems = src.element_slice(sp);
            if !elems.is_empty() {
                let elem_base = state.pending_elems.len();
                state.mark_active(src_id, src.nodes.len());
                state.stack.push(CloneTask::FinishArray {
                    src_node: src_id,
                    dst_node: dst_id,
                    elem_base,
                });
                for &child_src in elems.iter().rev() {
                    state.stack.push(CloneTask::Node {
                        src_id: child_src,
                        dst_slot: SlotTarget::ArrayElem,
                        depth: depth + 1,
                    });
                }
            }
        }
        DynNode::Object(sp) => {
            let fields = src.field_slice(sp);
            if !fields.is_empty() {
                let field_base = state.pending_fields.len();
                state.mark_active(src_id, src.nodes.len());
                state.stack.push(CloneTask::FinishObject {
                    src_node: src_id,
                    dst_node: dst_id,
                    field_base,
                });
                for entry in fields.iter().rev() {
                    let key_span = dst.intern_str(src.str_span(entry.key))?;
                    state.stack.push(CloneTask::Node {
                        src_id: entry.value,
                        dst_slot: SlotTarget::ObjectField(key_span),
                        depth: depth + 1,
                    });
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Copies a subtree iteratively from `src[src_id]` into `dst`, returning the new root `NodeId`.
pub(crate) fn clone_subtree_iterative(
    dst: &mut DynDoc,
    src: &DynDoc,
    src_id: NodeId,
) -> Result<NodeId, Error> {
    let mut state = CloneState {
        stack: Vec::with_capacity(16),
        pending_elems: Vec::new(),
        pending_fields: Vec::new(),
        active_bits: None,
        active_depth: 0,
        root_out: None,
    };

    state.stack.push(CloneTask::Node {
        src_id,
        dst_slot: SlotTarget::Root,
        depth: 0,
    });

    while let Some(task) = state.stack.pop() {
        match task {
            CloneTask::Node {
                src_id,
                dst_slot,
                depth,
            } => {
                clone_single_node(dst, src, src_id, dst_slot, depth, &mut state)?;
            }
            CloneTask::FinishArray {
                src_node,
                dst_node,
                elem_base,
            } => {
                state.clear_active(src_node);
                let start = u32::try_from(dst.elements.len())
                    .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "elements arena > u32"))?;
                let slice = state.pending_elems.get(elem_base..).unwrap_or(&[]);
                let len = u32::try_from(slice.len())
                    .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "array len > u32"))?;
                dst.elements.extend_from_slice(slice);
                state.pending_elems.truncate(elem_base);
                if let Some(slot) = dst.nodes.get_mut(dst_node.as_usize()) {
                    *slot = DynNode::Array(Span { start, len });
                }
            }
            CloneTask::FinishObject {
                src_node,
                dst_node,
                field_base,
            } => {
                state.clear_active(src_node);
                let start = u32::try_from(dst.fields.len())
                    .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "fields arena > u32"))?;
                let slice = state.pending_fields.get(field_base..).unwrap_or(&[]);
                let len = u32::try_from(slice.len())
                    .map_err(|_err| err_cold(ErrorKind::ArenaOverflow, "object len > u32"))?;
                dst.fields.extend_from_slice(slice);
                state.pending_fields.truncate(field_base);
                if let Some(slot) = dst.nodes.get_mut(dst_node.as_usize()) {
                    *slot = DynNode::Object(Span { start, len });
                }
            }
        }
    }

    state
        .root_out
        .ok_or_else(|| err_cold(ErrorKind::ArenaOverflow, "failed to clone subtree"))
}
