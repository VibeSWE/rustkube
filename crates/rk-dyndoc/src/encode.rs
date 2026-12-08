//! Iterative, deterministic canonical JSON encoder for [`crate::DynDoc`].
//!
//! Guarantees:
//! - Object keys are emitted in deterministic UTF-8 lexicographical order (already
//!   sorted in [`crate::DynDoc`]'s field arena).
//! - Exact RFC 8259 string escaping.
//! - Lossless `i64` and `u64` integer formatting.
//! - Round-trip `f64` formatting with `.0` suffix on integral floats so `Float` vs `Int`
//!   survives parse -> encode -> parse cleanly.
//! - Strictly iterative (zero call-stack recursion).

use std::fmt::Write as _;

use crate::{DynDoc, DynNode, NodeId, ObjectEntry};

enum EncodeFrame {
    Value(NodeId),
    ArrayItems {
        node_id: NodeId,
        start: usize,
        end: usize,
        next: usize,
    },
    ObjectFields {
        node_id: NodeId,
        start: usize,
        end: usize,
        next: usize,
    },
}

struct EncodeState {
    stack: Vec<EncodeFrame>,
    /// Lazily allocated active-ancestor bitset when container depth exceeds 64, keeping
    /// shallow docs at a single stack allocation while giving O(1) cycle checks at any depth.
    active_bits: Option<Vec<u64>>,
    active_depth: usize,
}

impl EncodeState {
    fn is_active_ancestor(&self, id: NodeId) -> bool {
        if let Some(bits) = self.active_bits.as_deref() {
            let idx = id.as_usize();
            bits.get(idx / 64)
                .is_some_and(|&w| (w & (1u64 << (idx % 64))) != 0)
        } else {
            self.stack.iter().any(|frame| match *frame {
                EncodeFrame::ArrayItems { node_id, .. }
                | EncodeFrame::ObjectFields { node_id, .. } => node_id == id,
                EncodeFrame::Value(_) => false,
            })
        }
    }

    fn mark_active(&mut self, id: NodeId, node_count: usize) {
        if self.active_bits.is_none() && self.active_depth >= 64 {
            let mut bits = vec![0u64; node_count.div_ceil(64)];
            for frame in &self.stack {
                match *frame {
                    EncodeFrame::ArrayItems { node_id, .. }
                    | EncodeFrame::ObjectFields { node_id, .. } => {
                        let idx = node_id.as_usize();
                        if let Some(word) = bits.get_mut(idx / 64) {
                            *word |= 1u64 << (idx % 64);
                        }
                    }
                    EncodeFrame::Value(_) => {}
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

    /// Pushes the first frame of a newly opened container, allocating the frame stack
    /// on first use with the same 16-frame capacity it used to be created with.
    #[inline]
    fn push_container_frame(&mut self, frame: EncodeFrame) {
        if self.stack.capacity() == 0 {
            self.stack.reserve(16);
        }
        self.stack.push(frame);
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

/// Encodes `node_id` from `doc` into `out` as canonical compact JSON.
pub(crate) fn encode_node_canonical(doc: &DynDoc, node_id: NodeId, out: &mut Vec<u8>) {
    // The frame stack is only needed once a non-empty container opens, so it is
    // allocated lazily (`EncodeState::push_container_frame`): encoding a scalar or an
    // empty container node performs zero heap allocations.
    let mut state = EncodeState {
        stack: Vec::new(),
        active_bits: None,
        active_depth: 0,
    };
    encode_value(doc, node_id, out, &mut state);

    while let Some(frame) = state.stack.pop() {
        match frame {
            EncodeFrame::Value(id) => encode_value(doc, id, out, &mut state),
            EncodeFrame::ArrayItems {
                node_id: arr_id,
                start,
                end,
                next,
            } => {
                if next >= end {
                    state.clear_active(arr_id);
                    out.push(b']');
                } else {
                    if next > start {
                        out.push(b',');
                    }
                    if let Some(&elem_id) = doc.elements.get(next) {
                        state.stack.push(EncodeFrame::ArrayItems {
                            node_id: arr_id,
                            start,
                            end,
                            next: next + 1,
                        });
                        state.stack.push(EncodeFrame::Value(elem_id));
                    } else {
                        state.clear_active(arr_id);
                        out.push(b']');
                    }
                }
            }
            EncodeFrame::ObjectFields {
                node_id: obj_id,
                start,
                end,
                next,
            } => {
                if next >= end {
                    state.clear_active(obj_id);
                    out.push(b'}');
                } else {
                    if next > start {
                        out.push(b',');
                    }
                    if let Some(&ObjectEntry { key, value }) = doc.fields.get(next) {
                        let key_str = doc.str_span(key);
                        write_escaped_str(key_str, out);
                        out.push(b':');
                        state.stack.push(EncodeFrame::ObjectFields {
                            node_id: obj_id,
                            start,
                            end,
                            next: next + 1,
                        });
                        state.stack.push(EncodeFrame::Value(value));
                    } else {
                        state.clear_active(obj_id);
                        out.push(b'}');
                    }
                }
            }
        }
    }
}

fn encode_value(doc: &DynDoc, id: NodeId, out: &mut Vec<u8>, state: &mut EncodeState) {
    let Some(node) = doc.node(id) else {
        out.extend_from_slice(b"null");
        return;
    };
    match node {
        DynNode::Null => out.extend_from_slice(b"null"),
        DynNode::Bool(true) => out.extend_from_slice(b"true"),
        DynNode::Bool(false) => out.extend_from_slice(b"false"),
        DynNode::Int(v) => write_i64(v, out),
        DynNode::Uint(v) => write_u64(v, out),
        DynNode::Float(v) => write_f64(v, out),
        DynNode::String(span) => write_escaped_str(doc.str_span(span), out),
        DynNode::Array(span) => {
            if state.is_active_ancestor(id) {
                out.extend_from_slice(b"null");
                return;
            }
            out.push(b'[');
            let start = span.start as usize;
            let end = start.saturating_add(span.len as usize);
            if start == end {
                out.push(b']');
            } else {
                state.mark_active(id, doc.nodes.len());
                state.push_container_frame(EncodeFrame::ArrayItems {
                    node_id: id,
                    start,
                    end,
                    next: start,
                });
            }
        }
        DynNode::Object(span) => {
            if state.is_active_ancestor(id) {
                out.extend_from_slice(b"null");
                return;
            }
            out.push(b'{');
            let start = span.start as usize;
            let end = start.saturating_add(span.len as usize);
            if start == end {
                out.push(b'}');
            } else {
                state.mark_active(id, doc.nodes.len());
                state.push_container_frame(EncodeFrame::ObjectFields {
                    node_id: id,
                    start,
                    end,
                    next: start,
                });
            }
        }
    }
}

/// Writes an `i64` in decimal directly into `out` with zero heap allocation.
fn write_i64(v: i64, out: &mut Vec<u8>) {
    if v < 0 {
        out.push(b'-');
    }
    write_u64(v.unsigned_abs(), out);
}

/// Writes a `u64` in decimal directly into `out` with zero heap allocation.
fn write_u64(mut v: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 20];
    let mut idx = buf.len();
    loop {
        idx -= 1;
        let digit = u8::try_from(v % 10).unwrap_or(0);
        if let Some(slot) = buf.get_mut(idx) {
            *slot = b'0' + digit;
        }
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if let Some(slice) = buf.get(idx..) {
        out.extend_from_slice(slice);
    }
}

/// Writes a finite `f64` losslessly into `out`, using scientific notation for extreme
/// magnitudes (`|v| < 1e-6` or `|v| >= 1e21`) so output stays compact and valid JSON,
/// and appending `.0` if neither `.` nor `e`/`E` is present so float kind survives round-trips.
fn write_f64(v: f64, out: &mut Vec<u8>) {
    if !v.is_finite() {
        out.extend_from_slice(b"null");
        return;
    }
    let bits = v.to_bits();
    if bits == 0 {
        out.extend_from_slice(b"0.0");
        return;
    }
    if bits == (-0.0f64).to_bits() {
        out.extend_from_slice(b"-0.0");
        return;
    }

    let abs = v.abs();
    let use_exp = !(1e-6..1e21).contains(&abs);

    // 512 bytes is larger than any possible finite f64 decimal or exponential formatting;
    // fallback to `String` guarantees lossless output with zero silent truncation.
    let mut buf = StackFmtBuf::<512>::new();
    let res = if use_exp {
        write!(buf, "{v:e}")
    } else {
        write!(buf, "{v}")
    };
    if res.is_ok() {
        let s = buf.as_bytes();
        out.extend_from_slice(s);
        if !s.contains(&b'.') && !s.contains(&b'e') && !s.contains(&b'E') {
            out.extend_from_slice(b".0");
        }
    } else {
        let fallback = format!("{v:e}");
        out.extend_from_slice(fallback.as_bytes());
        if !fallback.contains('.') && !fallback.contains('e') && !fallback.contains('E') {
            out.extend_from_slice(b".0");
        }
    }
}

struct StackFmtBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackFmtBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

impl<const N: usize> std::fmt::Write for StackFmtBuf<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let end = self.len.saturating_add(bytes.len());
        let Some(dst) = self.buf.get_mut(self.len..end) else {
            return Err(std::fmt::Error);
        };
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// Writes a JSON-quoted and escaped string directly into `out`.
pub(crate) fn write_escaped_str(s: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0c => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if let Some(chunk) = bytes.get(start..i) {
            out.extend_from_slice(chunk);
        }
        if let Some(e) = esc {
            out.extend_from_slice(e);
        } else {
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0f);
            let h = HEX.get(hi).copied().unwrap_or(b'0');
            let l = HEX.get(lo).copied().unwrap_or(b'0');
            out.extend_from_slice(&[b'\\', b'u', b'0', b'0', h, l]);
        }
        start = i + 1;
    }
    if let Some(tail) = bytes.get(start..) {
        out.extend_from_slice(tail);
    }
    out.push(b'"');
}
