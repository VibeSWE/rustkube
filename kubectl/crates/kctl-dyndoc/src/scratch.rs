//! Reusable scratch buffers, parse limits, and parser/encoder stacks.

use crate::{NodeId, ObjectEntry, StrSpan};

/// Maximum retained capacity (bytes) for reusable buffers before they are dropped.
pub const SCRATCH_MAX_RETAIN_BYTES: usize = 64 * 1024;

/// Clears a vector while dropping its allocation once retained memory exceeds 64 KiB.
pub(crate) fn reset_vec<T>(vec: &mut Vec<T>) {
    if vec.capacity().saturating_mul(core::mem::size_of::<T>()) > SCRATCH_MAX_RETAIN_BYTES {
        *vec = Vec::new();
    } else {
        vec.clear();
    }
}

/// Clears a string while dropping its allocation once retained memory exceeds 64 KiB.
pub(crate) fn reset_string(value: &mut String) {
    if value.capacity() > SCRATCH_MAX_RETAIN_BYTES {
        *value = String::new();
    } else {
        value.clear();
    }
}

/// Reusable byte buffer that caps retained capacity at [`SCRATCH_MAX_RETAIN_BYTES`].
#[derive(Debug, Default)]
pub struct ScratchBuf(Vec<u8>);

const _: () = assert!(core::mem::size_of::<ScratchBuf>() <= 24);

impl ScratchBuf {
    /// Creates an empty scratch buffer without allocating.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Creates an empty scratch buffer with at least `capacity` bytes reserved.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    /// Clears the buffer and drops oversized allocations above 64 KiB.
    pub fn reset(&mut self) {
        self.0.clear();
        if self.0.capacity() > SCRATCH_MAX_RETAIN_BYTES {
            self.0 = Vec::new();
        }
    }

    /// Current buffered bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Current contents interpreted as UTF-8, or an empty string if non-UTF-8 bytes were injected.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("")
    }

    /// Number of buffered bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when no bytes are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Mutable access to the underlying byte buffer.
    #[must_use]
    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }

    /// Appends raw bytes.
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// Appends a UTF-8 string.
    pub fn push_str(&mut self, value: &str) {
        self.0.extend_from_slice(value.as_bytes());
    }

    /// Appends a single byte.
    pub fn push_byte(&mut self, byte: u8) {
        self.0.push(byte);
    }
}

/// Limits and policy knobs controlling iterative JSON parsing.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ParseLimits {
    /// Maximum container nesting depth (root containers count as depth 1).
    pub max_depth: usize,
    /// Maximum accepted input length in bytes.
    pub max_bytes: usize,
    /// Maximum number of nodes (values and containers) created in the arena.
    pub max_nodes: usize,
    /// When `true`, duplicate object keys return [`crate::ErrorKind::DuplicateKey`]
    /// instead of keeping the last occurrence.
    pub reject_duplicate_keys: bool,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_depth: 128,
            max_bytes: 16 * 1024 * 1024,
            max_nodes: 2_000_000,
            reject_duplicate_keys: false,
        }
    }
}

/// Parser state for one open array or object container.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum FrameKind {
    /// An open array whose uncommitted items start at `start` in the scratch item stack.
    Array {
        /// Index into the scratch item stack where this container's items begin.
        start: usize,
    },
    /// An open object whose uncommitted entries start at `start` in the scratch entry stack.
    Object {
        /// Index into the scratch entry stack where this container's entries begin.
        start: usize,
    },
}

/// Next structural token expected by an open container.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum FrameState {
    /// Array just opened: expects `]` or a value.
    ArrayStart,
    /// Array after a comma: expects a value (never `]`).
    ArrayNext,
    /// Array after a value: expects `,` or `]`.
    ArrayAfter,
    /// Object just opened: expects `}` or a key.
    ObjectStart,
    /// Object after a comma: expects a key (never `}`).
    ObjectKey,
    /// Object after a key: expects `:`.
    ObjectColon,
    /// Object after `:`: expects a value.
    ObjectValue,
    /// Object after a value: expects `,` or `}`.
    ObjectAfter,
}

/// One open container frame on the iterative parser stack.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct ParseFrame {
    /// Container kind and its scratch stack start offset.
    pub(crate) kind: FrameKind,
    /// Wait state for the next structural token.
    pub(crate) state: FrameState,
    /// Key span awaiting its value in an open object.
    pub(crate) pending_key: Option<StrSpan>,
}

/// An object entry buffered in [`ParseScratch`] with its insertion sequence.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct ScratchEntry {
    /// Key/value pair being buffered for an open object.
    pub(crate) entry: ObjectEntry,
    /// Per-object insertion order used to preserve last-wins duplicate semantics.
    pub(crate) seq: u32,
}

/// Explicit task for the iterative JSON encoder stack.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum EncodeTask {
    /// Encode one value at the given nesting depth.
    Value {
        /// Node to encode.
        id: NodeId,
        /// Container nesting depth (root is `0`).
        depth: u32,
    },
    /// Continue encoding an array container.
    Array {
        /// Start index into [`crate::DynDoc::items`].
        start: u32,
        /// Number of items in the array.
        len: u32,
        /// Next item index to emit.
        index: u32,
        /// Nesting depth of the array container.
        depth: u32,
    },
    /// Continue encoding an object container.
    Object {
        /// Start index into [`crate::DynDoc::entries`].
        start: u32,
        /// Number of entries in the object.
        len: u32,
        /// Next entry index to emit.
        index: u32,
        /// Nesting depth of the object container.
        depth: u32,
    },
}

/// Reusable stacks for iterative parsing and encoding.
#[derive(Debug, Default)]
pub struct ParseScratch {
    pub(crate) frames: Vec<ParseFrame>,
    pub(crate) items: Vec<NodeId>,
    pub(crate) entries: Vec<ScratchEntry>,
    pub(crate) encode_tasks: Vec<EncodeTask>,
}

impl ParseScratch {
    /// Creates an empty scratch set without allocating.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            frames: Vec::new(),
            items: Vec::new(),
            entries: Vec::new(),
            encode_tasks: Vec::new(),
        }
    }

    /// Clears all scratch stacks and drops any allocation whose capacity exceeds 64 KiB.
    pub fn reset(&mut self) {
        reset_vec(&mut self.frames);
        reset_vec(&mut self.items);
        reset_vec(&mut self.entries);
        reset_vec(&mut self.encode_tasks);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_scratch_reset_shrinks_oversized_stacks() {
        let mut scratch = ParseScratch::new();
        scratch.frames.reserve(20_000);
        scratch.items.reserve(20_000);
        scratch.entries.reserve(20_000);
        scratch.encode_tasks.reserve(20_000);
        scratch.reset();
        assert_eq!(scratch.frames.capacity(), 0);
        assert_eq!(scratch.items.capacity(), 0);
        assert_eq!(scratch.entries.capacity(), 0);
        assert_eq!(scratch.encode_tasks.capacity(), 0);
    }

    #[test]
    fn parse_scratch_reset_keeps_small_capacity() {
        let mut scratch = ParseScratch::new();
        scratch.items.reserve(8);
        scratch.items.push(NodeId(1));
        scratch.reset();
        assert!(scratch.items.capacity() >= 8);
        assert!(scratch.items.is_empty());
    }
}
