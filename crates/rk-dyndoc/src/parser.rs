//! Bounded, strictly iterative RFC 8259 JSON parser with schema-guided
//! zero-allocation field pruning and duplicate-key reporting.

use std::cmp::Ordering;

use crate::error::{Error, ErrorKind, err_at_cold};
use crate::{DynDoc, DynNode, NodeId, ObjectEntry, ParseLimits, Span, StrSpan};

/// Action returned by [`ParseGuide::enter_object_field`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FieldAction {
    /// Parse and store the field's value into [`DynDoc`].
    Keep,
    /// Skip the field's JSON value in-place without allocating arena nodes or strings.
    /// Syntax and nesting depth are still strictly validated.
    Prune,
}

/// Hooks invoked by the iterative JSON parser for fused strict decoding,
/// structural pruning, and duplicate-key reporting.
pub trait ParseGuide {
    /// Called after parsing an object field key, before parsing its value.
    fn enter_object_field(&mut self, key: &str) -> FieldAction;

    /// Called after finishing a kept object field's value (not called when `Prune` was returned).
    fn exit_object_field(&mut self);

    /// Called before parsing element `index` of an array.
    fn enter_array_element(&mut self, index: usize);

    /// Called after finishing an array element's value.
    fn exit_array_element(&mut self);

    /// Called when an object contains duplicate occurrences of `key`.
    /// Invoked once per duplicate occurrence while the guide is positioned at the enclosing object.
    fn on_duplicate_key(&mut self, key: &str);

    /// [`Self::on_duplicate_key`] for a kept field, with the [`NodeId`] of the
    /// repeated occurrence's value. Node ids are allocated in document order
    /// (pre-order), so `value` positions the duplicate relative to every other
    /// value of the document. Invoked at object close, grouped by key with the
    /// occurrences of one key in document order. Defaults to
    /// [`Self::on_duplicate_key`].
    fn on_duplicate_key_at(&mut self, key: &str, value: NodeId) {
        let _ = value;
        self.on_duplicate_key(key);
    }

    /// Summary of one duplicated `key` of a kept object, invoked once per key
    /// right after its [`Self::on_duplicate_key_at`] calls: `first` is the
    /// value of the key's *first* occurrence (the position `sigs.k8s.io/json`
    /// first meets the member at, e.g. for unknown-field diagnostics) and
    /// `kept` the last-write-wins value the document retains. Default no-op.
    fn on_duplicate_key_span(&mut self, key: &str, first: NodeId, kept: NodeId) {
        let _ = (key, first, kept);
    }

    /// Returns `true` if the parser should also detect duplicate keys on pruned
    /// object fields and inside pruned subtrees (e.g., `FieldValidation::Warn` / `Strict`).
    ///
    /// Default is `false` so zero-overhead pruning skips duplicate tracking on ignored fields.
    fn track_pruned_duplicates(&self) -> bool {
        false
    }

    /// Called when entering a pruned object field while [`Self::track_pruned_duplicates`] is `true`.
    fn enter_pruned_object_field(&mut self, _key: &str) {}

    /// Called when exiting a pruned object field while [`Self::track_pruned_duplicates`] is `true`.
    fn exit_pruned_object_field(&mut self) {}

    /// Called when entering an array element inside a pruned subtree while
    /// [`Self::track_pruned_duplicates`] is `true`.
    fn enter_pruned_array_element(&mut self, _index: usize) {}

    /// Called when exiting an array element inside a pruned subtree while
    /// [`Self::track_pruned_duplicates`] is `true`.
    fn exit_pruned_array_element(&mut self) {}
}

/// Default [`ParseGuide`] that keeps every field and ignores duplicate keys.
#[derive(Copy, Clone, Debug, Default)]
pub struct KeepAllGuide;

impl ParseGuide for KeepAllGuide {
    fn enter_object_field(&mut self, _key: &str) -> FieldAction {
        FieldAction::Keep
    }

    fn exit_object_field(&mut self) {}

    fn enter_array_element(&mut self, _index: usize) {}

    fn exit_array_element(&mut self) {}

    fn on_duplicate_key(&mut self, _key: &str) {}
}

#[derive(Copy, Clone, Debug)]
enum SkipFrame {
    Array { next_index: usize },
    Object { key_base: usize, buf_base: usize },
}

/// Reusable scratch buffers for [`DynDoc::parse_with_scratch`].
///
/// Reusing a `ParseScratch` across parses eliminates temporary stack allocations
/// in steady state. Calling [`Self::reset`] clears all buffers and drops any
/// buffer whose capacity exceeds 64 KiB to prevent permanent memory retention.
#[derive(Clone, Debug, Default)]
pub struct ParseScratch {
    frames: Vec<Frame>,
    pending_elements: Vec<NodeId>,
    pending_fields: Vec<ObjectEntry>,
    scratch_key: String,
    skip_stack: Vec<u8>,
    skip_frames: Vec<SkipFrame>,
    pruned_key_buf: String,
    pruned_key_spans: Vec<StrSpan>,
}

const SCRATCH_MAX_RETAINED_BYTES: usize = 64 * 1024;

impl ParseScratch {
    /// Creates an empty scratch buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all internal scratch buffers and shrinks any buffer exceeding 64 KiB.
    pub fn reset(&mut self) {
        self.frames.clear();
        if self.frames.capacity() * core::mem::size_of::<Frame>() > SCRATCH_MAX_RETAINED_BYTES {
            self.frames = Vec::new();
        }
        self.pending_elements.clear();
        if self.pending_elements.capacity() * core::mem::size_of::<NodeId>()
            > SCRATCH_MAX_RETAINED_BYTES
        {
            self.pending_elements = Vec::new();
        }
        self.pending_fields.clear();
        if self.pending_fields.capacity() * core::mem::size_of::<ObjectEntry>()
            > SCRATCH_MAX_RETAINED_BYTES
        {
            self.pending_fields = Vec::new();
        }
        self.scratch_key.clear();
        if self.scratch_key.capacity() > SCRATCH_MAX_RETAINED_BYTES {
            self.scratch_key = String::new();
        }
        self.skip_stack.clear();
        if self.skip_stack.capacity() > SCRATCH_MAX_RETAINED_BYTES {
            self.skip_stack = Vec::new();
        }
        self.skip_frames.clear();
        if self.skip_frames.capacity() * core::mem::size_of::<SkipFrame>()
            > SCRATCH_MAX_RETAINED_BYTES
        {
            self.skip_frames = Vec::new();
        }
        self.pruned_key_buf.clear();
        if self.pruned_key_buf.capacity() > SCRATCH_MAX_RETAINED_BYTES {
            self.pruned_key_buf = String::new();
        }
        self.pruned_key_spans.clear();
        if self.pruned_key_spans.capacity() * core::mem::size_of::<StrSpan>()
            > SCRATCH_MAX_RETAINED_BYTES
        {
            self.pruned_key_spans = Vec::new();
        }
    }
}

#[derive(Copy, Clone, Debug)]
enum FrameKind {
    Array {
        elem_base: usize,
        next_index: usize,
    },
    Object {
        field_base: usize,
        pruned_key_base: usize,
        pruned_buf_base: usize,
    },
}

#[derive(Copy, Clone, Debug)]
struct Frame {
    node_id: NodeId,
    kind: FrameKind,
}

#[derive(Copy, Clone, Debug)]
enum ParseStep {
    Value,
    AfterValue,
}

pub(crate) fn parse_json<G: ParseGuide>(
    input: &[u8],
    limits: ParseLimits,
    scratch: &mut ParseScratch,
    guide: &mut G,
) -> Result<DynDoc, Error> {
    let (text, mut doc) = prepare_parse_doc(input, limits, scratch)?;
    let mut parser = Parser {
        bytes: text.as_bytes(),
        text,
        pos: 0,
        limits,
        doc: &mut doc,
        scratch,
        guide,
    };
    let root = parser.parse_root()?;
    doc.root = root;
    Ok(doc)
}

fn prepare_parse_doc<'a>(
    input: &'a [u8],
    limits: ParseLimits,
    scratch: &mut ParseScratch,
) -> Result<(&'a str, DynDoc), Error> {
    if input.len() > limits.max_bytes {
        return Err(err_at_cold(
            ErrorKind::ByteLimitExceeded,
            input.len(),
            format!(
                "JSON payload size {} exceeds limit {}",
                input.len(),
                limits.max_bytes
            ),
        ));
    }
    let text = std::str::from_utf8(input).map_err(|e| {
        err_at_cold(
            ErrorKind::InvalidUtf8,
            e.valid_up_to(),
            "JSON input is not valid UTF-8",
        )
    })?;

    scratch.reset();
    presize_scratch(scratch, input);

    // Heuristic pre-sizing cuts arena reallocations to ~4 total calls for typical CRDs.
    let est_nodes = (input.len() / 16).max(8).min(limits.max_nodes);
    let est_fields = (input.len() / 24).max(4);
    let est_elems = (input.len() / 48).max(4);
    let est_strings = (input.len() / 2).max(16);

    let doc = DynDoc {
        nodes: Vec::with_capacity(est_nodes),
        elements: Vec::with_capacity(est_elems),
        fields: Vec::with_capacity(est_fields),
        strings: String::with_capacity(est_strings),
        root: NodeId(0),
    };
    Ok((text, doc))
}

/// Inputs shorter than this (and non-object inputs) keep a fresh [`ParseScratch`]
/// lazily sized: scalars and tiny literals never touch most scratch buffers.
const SCRATCH_PRESIZE_MIN_INPUT: usize = 256;
/// Container nesting frames reserved up front for non-trivial inputs.
const SCRATCH_PRESIZE_FRAMES: usize = 16;
/// Pending array elements (summed over all open arrays) reserved up front.
const SCRATCH_PRESIZE_ELEMS: usize = 32;
/// Pending object fields (summed over all open objects) reserved up front.
const SCRATCH_PRESIZE_FIELDS: usize = 64;
/// Object-key decode buffer bytes reserved up front.
const SCRATCH_PRESIZE_KEY_BYTES: usize = 64;

// Reserved sizes stay far below the 64 KiB retention cap enforced by `reset`.
const _: () =
    assert!(SCRATCH_PRESIZE_FRAMES * core::mem::size_of::<Frame>() <= SCRATCH_MAX_RETAINED_BYTES);
const _: () = assert!(
    SCRATCH_PRESIZE_FIELDS * core::mem::size_of::<ObjectEntry>() <= SCRATCH_MAX_RETAINED_BYTES
);

/// Gives a fresh (zero-capacity) [`ParseScratch`] one right-sized allocation per hot
/// buffer instead of several doubling reallocations each (one-shot [`DynDoc::parse`],
/// `rk-schema` `decode_and_prune`) when the input is a non-trivial JSON object (every
/// Kubernetes object body). `Vec::reserve` is a no-op once a reused scratch already
/// holds this much, so steady-state reuse stays allocation-free.
fn presize_scratch(scratch: &mut ParseScratch, input: &[u8]) {
    if input.len() < SCRATCH_PRESIZE_MIN_INPUT {
        return;
    }
    let first = input
        .iter()
        .copied()
        .find(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    if first != Some(b'{') {
        return;
    }
    scratch.frames.reserve(SCRATCH_PRESIZE_FRAMES);
    scratch.pending_elements.reserve(SCRATCH_PRESIZE_ELEMS);
    scratch.pending_fields.reserve(SCRATCH_PRESIZE_FIELDS);
    scratch.scratch_key.reserve(SCRATCH_PRESIZE_KEY_BYTES);
}

struct Parser<'a, G> {
    bytes: &'a [u8],
    text: &'a str,
    pos: usize,
    limits: ParseLimits,
    doc: &'a mut DynDoc,
    scratch: &'a mut ParseScratch,
    guide: &'a mut G,
}

impl<G: ParseGuide> Parser<'_, G> {
    fn parse_root(&mut self) -> Result<NodeId, Error> {
        let mut root_id: Option<NodeId> = None;
        let mut step = ParseStep::Value;

        loop {
            match step {
                ParseStep::Value => {
                    step = self.parse_next_value(&mut root_id)?;
                }
                ParseStep::AfterValue => {
                    if let Some(next_step) = self.advance_parent()? {
                        step = next_step;
                    } else {
                        break;
                    }
                }
            }
        }

        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(err_at_cold(
                ErrorKind::Syntax,
                self.pos,
                "unexpected trailing data after JSON value",
            ));
        }

        root_id.ok_or_else(|| err_at_cold(ErrorKind::UnexpectedEof, self.pos, "empty JSON input"))
    }

    fn parse_next_value(&mut self, root_id: &mut Option<NodeId>) -> Result<ParseStep, Error> {
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(err_at_cold(
                ErrorKind::UnexpectedEof,
                self.pos,
                "expected JSON value",
            ));
        };

        match b {
            b'{' => self.open_object(root_id),
            b'[' => self.open_array(root_id),
            _ => {
                let id = self.parse_scalar(b)?;
                self.attach_node(id, root_id)?;
                Ok(ParseStep::AfterValue)
            }
        }
    }

    fn open_object(&mut self, root_id: &mut Option<NodeId>) -> Result<ParseStep, Error> {
        if self.scratch.frames.len() >= self.limits.max_depth {
            return Err(err_at_cold(
                ErrorKind::DepthLimitExceeded,
                self.pos,
                format!("JSON nesting depth exceeds limit {}", self.limits.max_depth),
            ));
        }
        self.pos += 1; // '{'
        let node_id = self.push_node(DynNode::Object(Span::EMPTY))?;
        self.attach_node(node_id, root_id)?;
        let field_base = self.scratch.pending_fields.len();
        let pruned_key_base = self.scratch.pruned_key_spans.len();
        let pruned_buf_base = self.scratch.pruned_key_buf.len();

        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(ParseStep::AfterValue);
        }

        self.scratch.frames.push(Frame {
            node_id,
            kind: FrameKind::Object {
                field_base,
                pruned_key_base,
                pruned_buf_base,
            },
        });
        self.parse_object_next_field()
    }

    fn open_array(&mut self, root_id: &mut Option<NodeId>) -> Result<ParseStep, Error> {
        if self.scratch.frames.len() >= self.limits.max_depth {
            return Err(err_at_cold(
                ErrorKind::DepthLimitExceeded,
                self.pos,
                format!("JSON nesting depth exceeds limit {}", self.limits.max_depth),
            ));
        }
        self.pos += 1; // '['
        let node_id = self.push_node(DynNode::Array(Span::EMPTY))?;
        self.attach_node(node_id, root_id)?;
        let elem_base = self.scratch.pending_elements.len();

        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(ParseStep::AfterValue);
        }

        self.scratch.frames.push(Frame {
            node_id,
            kind: FrameKind::Array {
                elem_base,
                next_index: 1,
            },
        });
        self.guide.enter_array_element(0);
        Ok(ParseStep::Value)
    }

    fn attach_node(&mut self, id: NodeId, root_id: &mut Option<NodeId>) -> Result<(), Error> {
        if let Some(frame) = self.scratch.frames.last() {
            match frame.kind {
                FrameKind::Array { .. } => {
                    self.scratch.pending_elements.push(id);
                }
                FrameKind::Object { .. } => {
                    if let Some(last) = self.scratch.pending_fields.last_mut() {
                        last.value = id;
                    }
                }
            }
        } else {
            *root_id = Some(id);
        }
        Ok(())
    }

    fn advance_parent(&mut self) -> Result<Option<ParseStep>, Error> {
        let Some(&frame) = self.scratch.frames.last() else {
            return Ok(None);
        };
        match frame.kind {
            FrameKind::Array {
                elem_base,
                next_index,
            } => {
                self.guide.exit_array_element();
                self.skip_ws();
                match self.bytes.get(self.pos) {
                    Some(&b',') => {
                        self.pos += 1;
                        if let Some(top) = self.scratch.frames.last_mut() {
                            top.kind = FrameKind::Array {
                                elem_base,
                                next_index: next_index + 1,
                            };
                        }
                        self.guide.enter_array_element(next_index);
                        Ok(Some(ParseStep::Value))
                    }
                    Some(&b']') => {
                        self.pos += 1;
                        self.scratch.frames.pop();
                        self.finish_array(frame.node_id, elem_base)?;
                        Ok(Some(ParseStep::AfterValue))
                    }
                    Some(_) => Err(err_at_cold(
                        ErrorKind::Syntax,
                        self.pos,
                        "expected ',' or ']' in JSON array",
                    )),
                    None => Err(err_at_cold(
                        ErrorKind::UnexpectedEof,
                        self.pos,
                        "unterminated JSON array",
                    )),
                }
            }
            FrameKind::Object {
                field_base,
                pruned_key_base,
                pruned_buf_base,
            } => {
                self.guide.exit_object_field();
                self.skip_ws();
                match self.bytes.get(self.pos) {
                    Some(&b',') => {
                        self.pos += 1;
                        self.parse_object_next_field().map(Some)
                    }
                    Some(&b'}') => {
                        self.pos += 1;
                        self.scratch.frames.pop();
                        self.finish_object(
                            frame.node_id,
                            field_base,
                            pruned_key_base,
                            pruned_buf_base,
                        )?;
                        Ok(Some(ParseStep::AfterValue))
                    }
                    Some(_) => Err(err_at_cold(
                        ErrorKind::Syntax,
                        self.pos,
                        "expected ',' or '}' in JSON object",
                    )),
                    None => Err(err_at_cold(
                        ErrorKind::UnexpectedEof,
                        self.pos,
                        "unterminated JSON object",
                    )),
                }
            }
        }
    }

    /// Reads object fields in a loop until either a kept field is found (returning
    /// `ParseStep::Value`) or the enclosing object closes (`ParseStep::AfterValue`).
    /// Pruned fields are skipped in-place with zero arena allocation.
    fn parse_object_next_field(&mut self) -> Result<ParseStep, Error> {
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(err_at_cold(
                    ErrorKind::Syntax,
                    self.pos,
                    "expected string key in JSON object",
                ));
            }
            self.parse_string_into_scratch_key()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(err_at_cold(
                    ErrorKind::Syntax,
                    self.pos,
                    "expected ':' after object key",
                ));
            }
            self.pos += 1;

            let action = self.guide.enter_object_field(&self.scratch.scratch_key);
            match action {
                FieldAction::Keep => {
                    let key_span = self.push_str_from_scratch_key()?;
                    self.scratch.pending_fields.push(ObjectEntry {
                        key: key_span,
                        value: NodeId(0),
                    });
                    return Ok(ParseStep::Value);
                }
                FieldAction::Prune => {
                    let depth = self.scratch.frames.len();
                    if self.guide.track_pruned_duplicates() {
                        let span = self.push_pruned_key_from_scratch()?;
                        let key_slice = str_from(&self.scratch.pruned_key_buf, span);
                        self.guide.enter_pruned_object_field(key_slice);
                        self.skip_value_tracking_duplicates(depth)?;
                        self.guide.exit_pruned_object_field();
                    } else {
                        self.skip_value_iterative(depth)?;
                    }
                    self.skip_ws();
                    match self.bytes.get(self.pos) {
                        Some(&b',') => {
                            self.pos += 1;
                        }
                        Some(&b'}') => {
                            self.pos += 1;
                            if let Some(frame) = self.scratch.frames.pop() {
                                if let FrameKind::Object {
                                    field_base,
                                    pruned_key_base,
                                    pruned_buf_base,
                                } = frame.kind
                                {
                                    self.finish_object(
                                        frame.node_id,
                                        field_base,
                                        pruned_key_base,
                                        pruned_buf_base,
                                    )?;
                                }
                            }
                            return Ok(ParseStep::AfterValue);
                        }
                        Some(_) => {
                            return Err(err_at_cold(
                                ErrorKind::Syntax,
                                self.pos,
                                "expected ',' or '}' after skipped object field",
                            ));
                        }
                        None => {
                            return Err(err_at_cold(
                                ErrorKind::UnexpectedEof,
                                self.pos,
                                "unterminated JSON object",
                            ));
                        }
                    }
                }
            }
        }
    }

    fn finish_array(&mut self, node_id: NodeId, elem_base: usize) -> Result<(), Error> {
        let start = u32::try_from(self.doc.elements.len()).map_err(|_err| {
            err_at_cold(ErrorKind::ArenaOverflow, self.pos, "elements arena > u32")
        })?;
        let slice = self
            .scratch
            .pending_elements
            .get(elem_base..)
            .unwrap_or(&[]);
        let len = u32::try_from(slice.len())
            .map_err(|_err| err_at_cold(ErrorKind::ArenaOverflow, self.pos, "array len > u32"))?;
        self.doc.elements.extend_from_slice(slice);
        self.scratch.pending_elements.truncate(elem_base);
        if let Some(slot) = self.doc.nodes.get_mut(node_id.as_usize()) {
            *slot = DynNode::Array(Span { start, len });
        }
        Ok(())
    }

    fn finish_object(
        &mut self,
        node_id: NodeId,
        field_base: usize,
        pruned_key_base: usize,
        pruned_buf_base: usize,
    ) -> Result<(), Error> {
        let strings = &self.doc.strings;
        let slice = self
            .scratch
            .pending_fields
            .get_mut(field_base..)
            .unwrap_or(&mut []);

        if slice.len() > 1 {
            // Fast path: check if keys are already strictly ascending.
            let mut strictly_sorted = true;
            for pair in slice.windows(2) {
                if let [a, b] = pair {
                    let ka = str_from(strings, a.key);
                    let kb = str_from(strings, b.key);
                    if ka >= kb {
                        strictly_sorted = false;
                        break;
                    }
                }
            }
            if !strictly_sorted {
                // Stable sort preserves insertion order for duplicate keys (last-write-wins).
                slice.sort_by(|a, b| str_from(strings, a.key).cmp(str_from(strings, b.key)));
            }
        }

        let start = u32::try_from(self.doc.fields.len()).map_err(|_err| {
            err_at_cold(ErrorKind::ArenaOverflow, self.pos, "fields arena > u32")
        })?;

        let mut count = 0u32;
        let mut idx = 0usize;
        while let Some(&entry) = slice.get(idx) {
            let key_str = str_from(strings, entry.key);
            let mut chosen = entry;
            while let Some(&next) = slice.get(idx + 1) {
                if str_from(strings, next.key) == key_str {
                    self.guide.on_duplicate_key_at(key_str, next.value);
                    chosen = next;
                    idx += 1;
                } else {
                    break;
                }
            }
            if chosen.value != entry.value {
                self.guide
                    .on_duplicate_key_span(key_str, entry.value, chosen.value);
            }
            self.doc.fields.push(chosen);
            count = count.checked_add(1).ok_or_else(|| {
                err_at_cold(ErrorKind::ArenaOverflow, self.pos, "object len > u32")
            })?;
            idx += 1;
        }

        self.scratch.pending_fields.truncate(field_base);
        if self.scratch.pruned_key_spans.len() > pruned_key_base {
            self.flush_pruned_duplicates(pruned_key_base, pruned_buf_base);
        }
        if let Some(slot) = self.doc.nodes.get_mut(node_id.as_usize()) {
            *slot = DynNode::Object(Span { start, len: count });
        }
        Ok(())
    }

    fn push_pruned_key_from_scratch(&mut self) -> Result<StrSpan, Error> {
        let offset = u32::try_from(self.scratch.pruned_key_buf.len()).map_err(|_err| {
            err_at_cold(ErrorKind::ArenaOverflow, self.pos, "pruned key buf > u32")
        })?;
        let len = u32::try_from(self.scratch.scratch_key.len()).map_err(|_err| {
            err_at_cold(ErrorKind::ArenaOverflow, self.pos, "pruned key len > u32")
        })?;
        self.scratch
            .pruned_key_buf
            .push_str(&self.scratch.scratch_key);
        let span = StrSpan { offset, len };
        self.scratch.pruned_key_spans.push(span);
        Ok(span)
    }

    fn flush_pruned_duplicates(&mut self, key_base: usize, buf_base: usize) {
        let buf = &self.scratch.pruned_key_buf;
        let spans = self
            .scratch
            .pruned_key_spans
            .get_mut(key_base..)
            .unwrap_or(&mut []);
        if spans.len() > 1 {
            spans.sort_by(|a, b| str_from(buf, *a).cmp(str_from(buf, *b)));
            for pair in spans.windows(2) {
                if let [a, b] = pair {
                    let ka = str_from(buf, *a);
                    if ka == str_from(buf, *b) {
                        self.guide.on_duplicate_key(ka);
                    }
                }
            }
        }
        self.scratch.pruned_key_spans.truncate(key_base);
        self.scratch.pruned_key_buf.truncate(buf_base);
    }

    fn parse_scalar(&mut self, first: u8) -> Result<NodeId, Error> {
        match first {
            b'"' => {
                let span = self.parse_string_into_arena()?;
                self.push_node(DynNode::String(span))
            }
            b't' => {
                self.expect_literal(b"true")?;
                self.push_node(DynNode::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                self.push_node(DynNode::Bool(false))
            }
            b'n' => {
                self.expect_literal(b"null")?;
                self.push_node(DynNode::Null)
            }
            b'-' | b'0'..=b'9' => {
                let node = self.parse_number()?;
                self.push_node(node)
            }
            _ => Err(err_at_cold(
                ErrorKind::Syntax,
                self.pos,
                format!("unexpected byte 0x{first:02x} starting JSON value"),
            )),
        }
    }

    fn push_node(&mut self, node: DynNode) -> Result<NodeId, Error> {
        if self.doc.nodes.len() >= self.limits.max_nodes {
            return Err(err_at_cold(
                ErrorKind::NodeLimitExceeded,
                self.pos,
                format!("JSON node count exceeds limit {}", self.limits.max_nodes),
            ));
        }
        let idx = u32::try_from(self.doc.nodes.len())
            .map_err(|_err| err_at_cold(ErrorKind::ArenaOverflow, self.pos, "node arena > u32"))?;
        self.doc.nodes.push(node);
        Ok(NodeId(idx))
    }

    fn push_str_from_scratch_key(&mut self) -> Result<StrSpan, Error> {
        let offset = u32::try_from(self.doc.strings.len()).map_err(|_err| {
            err_at_cold(ErrorKind::ArenaOverflow, self.pos, "string arena > u32")
        })?;
        let len = u32::try_from(self.scratch.scratch_key.len())
            .map_err(|_err| err_at_cold(ErrorKind::ArenaOverflow, self.pos, "string len > u32"))?;
        self.doc.strings.push_str(&self.scratch.scratch_key);
        Ok(StrSpan { offset, len })
    }

    fn parse_string_into_arena(&mut self) -> Result<StrSpan, Error> {
        let offset = u32::try_from(self.doc.strings.len()).map_err(|_err| {
            err_at_cold(ErrorKind::ArenaOverflow, self.pos, "string arena > u32")
        })?;
        parse_json_string(self.text, self.bytes, &mut self.pos, &mut self.doc.strings)?;
        let end = u32::try_from(self.doc.strings.len()).map_err(|_err| {
            err_at_cold(ErrorKind::ArenaOverflow, self.pos, "string arena > u32")
        })?;
        Ok(StrSpan {
            offset,
            len: end.saturating_sub(offset),
        })
    }

    fn parse_string_into_scratch_key(&mut self) -> Result<(), Error> {
        self.scratch.scratch_key.clear();
        parse_json_string(
            self.text,
            self.bytes,
            &mut self.pos,
            &mut self.scratch.scratch_key,
        )
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), Error> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(err_at_cold(
                ErrorKind::Syntax,
                self.pos,
                "invalid JSON literal",
            ))
        }
    }

    fn parse_number(&mut self) -> Result<DynNode, Error> {
        let start = self.pos;
        let is_float = scan_json_number(self.bytes, &mut self.pos)?;
        let raw = self.text.get(start..self.pos).unwrap_or("");
        if !is_float {
            if let Ok(v) = raw.parse::<i64>() {
                return Ok(DynNode::Int(v));
            }
            if !raw.starts_with('-') {
                if let Ok(v) = raw.parse::<u64>() {
                    return Ok(DynNode::Uint(v));
                }
            }
            return Err(err_at_cold(
                ErrorKind::InvalidNumber,
                start,
                "JSON integer literal overflows 64-bit integer range",
            ));
        }
        let f = raw
            .parse::<f64>()
            .map_err(|_err| err_at_cold(ErrorKind::InvalidNumber, start, "invalid JSON number"))?;
        if !f.is_finite() {
            return Err(err_at_cold(
                ErrorKind::NonFiniteFloat,
                start,
                "JSON number overflows finite f64 range",
            ));
        }
        if (f.to_bits() & 0x7fff_ffff_ffff_ffff) == 0 && significand_has_nonzero_digit(raw) {
            return Err(err_at_cold(
                ErrorKind::InvalidNumber,
                start,
                "JSON number underflows finite f64 range",
            ));
        }
        Ok(DynNode::Float(f))
    }

    /// Iteratively skips a pruned JSON value while tracking nested duplicate keys for
    /// `FieldValidation::Warn` / `Strict` mode.
    fn skip_value_tracking_duplicates(&mut self, base_depth: usize) -> Result<(), Error> {
        self.scratch.skip_frames.clear();
        let mut expecting_value = true;

        loop {
            if expecting_value {
                expecting_value = self.skip_one_value_tracking(base_depth)?;
            } else if let Some(next_expecting) = self.skip_advance_container_tracking()? {
                expecting_value = next_expecting;
            } else {
                return Ok(());
            }
        }
    }

    fn skip_one_value_tracking(&mut self, base_depth: usize) -> Result<bool, Error> {
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(err_at_cold(
                ErrorKind::UnexpectedEof,
                self.pos,
                "expected JSON value",
            ));
        };
        match b {
            b'{' => {
                if base_depth + self.scratch.skip_frames.len() >= self.limits.max_depth {
                    return Err(err_at_cold(
                        ErrorKind::DepthLimitExceeded,
                        self.pos,
                        format!("JSON nesting depth exceeds limit {}", self.limits.max_depth),
                    ));
                }
                self.pos += 1;
                self.skip_ws();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    Ok(false)
                } else {
                    let key_base = self.scratch.pruned_key_spans.len();
                    let buf_base = self.scratch.pruned_key_buf.len();
                    self.scratch
                        .skip_frames
                        .push(SkipFrame::Object { key_base, buf_base });
                    self.skip_tracking_object_key_colon()?;
                    Ok(true)
                }
            }
            b'[' => {
                if base_depth + self.scratch.skip_frames.len() >= self.limits.max_depth {
                    return Err(err_at_cold(
                        ErrorKind::DepthLimitExceeded,
                        self.pos,
                        format!("JSON nesting depth exceeds limit {}", self.limits.max_depth),
                    ));
                }
                self.pos += 1;
                self.skip_ws();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    Ok(false)
                } else {
                    self.scratch
                        .skip_frames
                        .push(SkipFrame::Array { next_index: 1 });
                    self.guide.enter_pruned_array_element(0);
                    Ok(true)
                }
            }
            b'"' => {
                skip_json_string(self.bytes, &mut self.pos)?;
                Ok(false)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok(false)
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(false)
            }
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(false)
            }
            b'-' | b'0'..=b'9' => {
                self.skip_number()?;
                Ok(false)
            }
            _ => Err(err_at_cold(
                ErrorKind::Syntax,
                self.pos,
                "unexpected byte in skipped JSON value",
            )),
        }
    }

    fn skip_advance_container_tracking(&mut self) -> Result<Option<bool>, Error> {
        let Some(&top) = self.scratch.skip_frames.last() else {
            return Ok(None);
        };
        match top {
            SkipFrame::Array { next_index } => {
                self.guide.exit_pruned_array_element();
                self.skip_ws();
                match self.bytes.get(self.pos) {
                    Some(&b',') => {
                        self.pos += 1;
                        if let Some(slot) = self.scratch.skip_frames.last_mut() {
                            *slot = SkipFrame::Array {
                                next_index: next_index + 1,
                            };
                        }
                        self.guide.enter_pruned_array_element(next_index);
                        Ok(Some(true))
                    }
                    Some(&b']') => {
                        self.pos += 1;
                        self.scratch.skip_frames.pop();
                        Ok(Some(false))
                    }
                    _ => Err(err_at_cold(
                        ErrorKind::Syntax,
                        self.pos,
                        "expected ',' or ']' in skipped array",
                    )),
                }
            }
            SkipFrame::Object { key_base, buf_base } => {
                self.guide.exit_pruned_object_field();
                self.skip_ws();
                match self.bytes.get(self.pos) {
                    Some(&b',') => {
                        self.pos += 1;
                        self.skip_ws();
                        self.skip_tracking_object_key_colon()?;
                        Ok(Some(true))
                    }
                    Some(&b'}') => {
                        self.pos += 1;
                        self.scratch.skip_frames.pop();
                        self.flush_pruned_duplicates(key_base, buf_base);
                        Ok(Some(false))
                    }
                    _ => Err(err_at_cold(
                        ErrorKind::Syntax,
                        self.pos,
                        "expected ',' or '}' in skipped object",
                    )),
                }
            }
        }
    }

    fn skip_tracking_object_key_colon(&mut self) -> Result<(), Error> {
        self.parse_string_into_scratch_key()?;
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b':') {
            return Err(err_at_cold(
                ErrorKind::Syntax,
                self.pos,
                "expected ':' in skipped object",
            ));
        }
        self.pos += 1;
        let span = self.push_pruned_key_from_scratch()?;
        let key_slice = str_from(&self.scratch.pruned_key_buf, span);
        self.guide.enter_pruned_object_field(key_slice);
        Ok(())
    }

    /// Iteratively skips a complete JSON value while enforcing syntax and nesting depth.
    /// Zero allocations into `self.doc`.
    fn skip_value_iterative(&mut self, base_depth: usize) -> Result<(), Error> {
        self.scratch.skip_stack.clear();
        let mut expecting_value = true;

        loop {
            if expecting_value {
                expecting_value = self.skip_one_value(base_depth)?;
            } else if let Some(next_expecting) = self.skip_advance_container()? {
                expecting_value = next_expecting;
            } else {
                return Ok(());
            }
        }
    }

    fn skip_one_value(&mut self, base_depth: usize) -> Result<bool, Error> {
        const STATE_ARRAY: u8 = 1;
        const STATE_OBJECT: u8 = 2;

        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(err_at_cold(
                ErrorKind::UnexpectedEof,
                self.pos,
                "expected JSON value",
            ));
        };
        match b {
            b'{' => {
                if base_depth + self.scratch.skip_stack.len() >= self.limits.max_depth {
                    return Err(err_at_cold(
                        ErrorKind::DepthLimitExceeded,
                        self.pos,
                        format!("JSON nesting depth exceeds limit {}", self.limits.max_depth),
                    ));
                }
                self.pos += 1;
                self.skip_ws();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    Ok(false)
                } else {
                    self.scratch.skip_stack.push(STATE_OBJECT);
                    self.skip_object_key_colon()?;
                    Ok(true)
                }
            }
            b'[' => {
                if base_depth + self.scratch.skip_stack.len() >= self.limits.max_depth {
                    return Err(err_at_cold(
                        ErrorKind::DepthLimitExceeded,
                        self.pos,
                        format!("JSON nesting depth exceeds limit {}", self.limits.max_depth),
                    ));
                }
                self.pos += 1;
                self.skip_ws();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    Ok(false)
                } else {
                    self.scratch.skip_stack.push(STATE_ARRAY);
                    Ok(true)
                }
            }
            b'"' => {
                skip_json_string(self.bytes, &mut self.pos)?;
                Ok(false)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok(false)
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(false)
            }
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(false)
            }
            b'-' | b'0'..=b'9' => {
                self.skip_number()?;
                Ok(false)
            }
            _ => Err(err_at_cold(
                ErrorKind::Syntax,
                self.pos,
                "unexpected byte in skipped JSON value",
            )),
        }
    }

    fn skip_advance_container(&mut self) -> Result<Option<bool>, Error> {
        const STATE_ARRAY: u8 = 1;
        const STATE_OBJECT: u8 = 2;

        let Some(&top) = self.scratch.skip_stack.last() else {
            return Ok(None);
        };
        self.skip_ws();
        match top {
            STATE_ARRAY => match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                    Ok(Some(true))
                }
                Some(&b']') => {
                    self.pos += 1;
                    self.scratch.skip_stack.pop();
                    Ok(Some(false))
                }
                _ => Err(err_at_cold(
                    ErrorKind::Syntax,
                    self.pos,
                    "expected ',' or ']' in skipped array",
                )),
            },
            STATE_OBJECT => match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    self.skip_object_key_colon()?;
                    Ok(Some(true))
                }
                Some(&b'}') => {
                    self.pos += 1;
                    self.scratch.skip_stack.pop();
                    Ok(Some(false))
                }
                _ => Err(err_at_cold(
                    ErrorKind::Syntax,
                    self.pos,
                    "expected ',' or '}' in skipped object",
                )),
            },
            _ => Ok(None),
        }
    }

    fn skip_object_key_colon(&mut self) -> Result<(), Error> {
        skip_json_string(self.bytes, &mut self.pos)?;
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b':') {
            return Err(err_at_cold(
                ErrorKind::Syntax,
                self.pos,
                "expected ':' in skipped object",
            ));
        }
        self.pos += 1;
        Ok(())
    }

    fn skip_number(&mut self) -> Result<(), Error> {
        let start = self.pos;
        let is_float = scan_json_number(self.bytes, &mut self.pos)?;
        let raw = self.text.get(start..self.pos).unwrap_or("");
        if !is_float {
            if raw.parse::<i64>().is_ok() {
                return Ok(());
            }
            if !raw.starts_with('-') && raw.parse::<u64>().is_ok() {
                return Ok(());
            }
            return Err(err_at_cold(
                ErrorKind::InvalidNumber,
                start,
                "JSON integer literal overflows 64-bit integer range",
            ));
        }
        let f = raw
            .parse::<f64>()
            .map_err(|_err| err_at_cold(ErrorKind::InvalidNumber, start, "invalid JSON number"))?;
        if !f.is_finite() {
            return Err(err_at_cold(
                ErrorKind::NonFiniteFloat,
                start,
                "JSON number overflows finite f64 range",
            ));
        }
        if (f.to_bits() & 0x7fff_ffff_ffff_ffff) == 0 && significand_has_nonzero_digit(raw) {
            return Err(err_at_cold(
                ErrorKind::InvalidNumber,
                start,
                "JSON number underflows finite f64 range",
            ));
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }
}

fn str_from(strings: &str, span: StrSpan) -> &str {
    let start = span.offset as usize;
    let end = start.saturating_add(span.len as usize);
    strings.get(start..end).unwrap_or("")
}

fn significand_has_nonzero_digit(raw: &str) -> bool {
    for b in raw.bytes() {
        match b {
            b'e' | b'E' => break,
            b'1'..=b'9' => return true,
            _ => {}
        }
    }
    false
}

/// Scans an RFC 8259 JSON number literal starting at `*pos`, returning `true` if
/// the literal contains a fractional or exponent component.
fn scan_json_number(bytes: &[u8], pos: &mut usize) -> Result<bool, Error> {
    let start = *pos;
    if bytes.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    match bytes.get(*pos) {
        Some(&b'0') => {
            *pos += 1;
            if matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                return Err(err_at_cold(
                    ErrorKind::InvalidNumber,
                    start,
                    "leading zero not allowed in JSON number",
                ));
            }
        }
        Some(b'1'..=b'9') => {
            *pos += 1;
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
        }
        _ => {
            return Err(err_at_cold(
                ErrorKind::InvalidNumber,
                start,
                "expected digit in JSON number",
            ));
        }
    }

    let mut is_float = false;
    if bytes.get(*pos) == Some(&b'.') {
        is_float = true;
        *pos += 1;
        if !matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            return Err(err_at_cold(
                ErrorKind::InvalidNumber,
                *pos,
                "expected digit after decimal point",
            ));
        }
        while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
    }

    if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
        is_float = true;
        *pos += 1;
        if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        if !matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            return Err(err_at_cold(
                ErrorKind::InvalidNumber,
                *pos,
                "expected digit in exponent",
            ));
        }
        while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
    }

    Ok(is_float)
}

/// Parses a JSON string literal starting at `*pos` (pointing at opening `"`), appending
/// the unescaped UTF-8 content into `out`.
fn parse_json_string(
    text: &str,
    bytes: &[u8],
    pos: &mut usize,
    out: &mut String,
) -> Result<(), Error> {
    if bytes.get(*pos) != Some(&b'"') {
        return Err(err_at_cold(
            ErrorKind::Syntax,
            *pos,
            "expected opening '\"' for JSON string",
        ));
    }
    *pos += 1;
    let mut chunk_start = *pos;

    while let Some(&b) = bytes.get(*pos) {
        match b {
            b'"' => {
                if let Some(chunk) = text.get(chunk_start..*pos) {
                    out.push_str(chunk);
                }
                *pos += 1;
                return Ok(());
            }
            b'\\' => {
                if let Some(chunk) = text.get(chunk_start..*pos) {
                    out.push_str(chunk);
                }
                *pos += 1;
                decode_escape(bytes, pos, out)?;
                chunk_start = *pos;
            }
            0x00..=0x1f => {
                return Err(err_at_cold(
                    ErrorKind::InvalidEscape,
                    *pos,
                    "unescaped control character in JSON string",
                ));
            }
            _ => {
                *pos += 1;
            }
        }
    }

    Err(err_at_cold(
        ErrorKind::UnexpectedEof,
        *pos,
        "unterminated JSON string",
    ))
}

/// Validates and skips a JSON string literal without allocating or writing output.
fn skip_json_string(bytes: &[u8], pos: &mut usize) -> Result<(), Error> {
    if bytes.get(*pos) != Some(&b'"') {
        return Err(err_at_cold(
            ErrorKind::Syntax,
            *pos,
            "expected opening '\"' for JSON string",
        ));
    }
    *pos += 1;
    while let Some(&b) = bytes.get(*pos) {
        match b {
            b'"' => {
                *pos += 1;
                return Ok(());
            }
            b'\\' => {
                *pos += 1;
                skip_escape(bytes, pos)?;
            }
            0x00..=0x1f => {
                return Err(err_at_cold(
                    ErrorKind::InvalidEscape,
                    *pos,
                    "unescaped control character in JSON string",
                ));
            }
            _ => {
                *pos += 1;
            }
        }
    }
    Err(err_at_cold(
        ErrorKind::UnexpectedEof,
        *pos,
        "unterminated JSON string",
    ))
}

fn decode_escape(bytes: &[u8], pos: &mut usize, out: &mut String) -> Result<(), Error> {
    let Some(&esc) = bytes.get(*pos) else {
        return Err(err_at_cold(
            ErrorKind::UnexpectedEof,
            *pos,
            "unterminated escape sequence",
        ));
    };
    *pos += 1;
    match esc {
        b'"' => out.push('"'),
        b'\\' => out.push('\\'),
        b'/' => out.push('/'),
        b'b' => out.push('\u{0008}'),
        b'f' => out.push('\u{000c}'),
        b'n' => out.push('\n'),
        b'r' => out.push('\r'),
        b't' => out.push('\t'),
        b'u' => {
            let ch = decode_unicode_escape(bytes, pos)?;
            out.push(ch);
        }
        _ => {
            return Err(err_at_cold(
                ErrorKind::InvalidEscape,
                *pos - 1,
                "invalid escape character in JSON string",
            ));
        }
    }
    Ok(())
}

fn skip_escape(bytes: &[u8], pos: &mut usize) -> Result<(), Error> {
    let Some(&esc) = bytes.get(*pos) else {
        return Err(err_at_cold(
            ErrorKind::UnexpectedEof,
            *pos,
            "unterminated escape sequence",
        ));
    };
    *pos += 1;
    match esc {
        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => Ok(()),
        b'u' => {
            let _ = decode_unicode_escape(bytes, pos)?;
            Ok(())
        }
        _ => Err(err_at_cold(
            ErrorKind::InvalidEscape,
            *pos - 1,
            "invalid escape character in JSON string",
        )),
    }
}

fn decode_unicode_escape(bytes: &[u8], pos: &mut usize) -> Result<char, Error> {
    let code = parse_hex4(bytes, pos)?;
    if (0xD800..=0xDBFF).contains(&code) {
        // High surrogate must be followed by \uXXXX low surrogate.
        if bytes.get(*pos) != Some(&b'\\') || bytes.get(*pos + 1) != Some(&b'u') {
            return Err(err_at_cold(
                ErrorKind::InvalidEscape,
                *pos,
                "unpaired high UTF-16 surrogate in JSON string",
            ));
        }
        *pos += 2;
        let low = parse_hex4(bytes, pos)?;
        if !(0xDC00..=0xDFFF).contains(&low) {
            return Err(err_at_cold(
                ErrorKind::InvalidEscape,
                *pos,
                "expected low UTF-16 surrogate after high surrogate",
            ));
        }
        let combined = 0x10000 + ((u32::from(code) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
        char::from_u32(combined).ok_or_else(|| {
            err_at_cold(
                ErrorKind::InvalidEscape,
                *pos,
                "invalid Unicode scalar value",
            )
        })
    } else if (0xDC00..=0xDFFF).contains(&code) {
        Err(err_at_cold(
            ErrorKind::InvalidEscape,
            *pos,
            "unexpected lone low UTF-16 surrogate in JSON string",
        ))
    } else {
        char::from_u32(u32::from(code)).ok_or_else(|| {
            err_at_cold(
                ErrorKind::InvalidEscape,
                *pos,
                "invalid Unicode scalar value",
            )
        })
    }
}

fn parse_hex4(bytes: &[u8], pos: &mut usize) -> Result<u16, Error> {
    let end = pos.saturating_add(4);
    let Some(hex) = bytes.get(*pos..end) else {
        return Err(err_at_cold(
            ErrorKind::UnexpectedEof,
            *pos,
            "truncated \\uXXXX escape sequence",
        ));
    };
    let mut val = 0u16;
    for &b in hex {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a') + 10,
            b'A'..=b'F' => u16::from(b - b'A') + 10,
            _ => {
                return Err(err_at_cold(
                    ErrorKind::InvalidEscape,
                    *pos,
                    "non-hex digit in \\uXXXX escape",
                ));
            }
        };
        val = (val << 4) | digit;
    }
    *pos = end;
    Ok(val)
}

/// Compares two finite `f64` values with `-0.0 == 0.0` semantics (avoiding `clippy::float_cmp`).
#[must_use]
pub(crate) fn float_eq_canonical(a: f64, b: f64) -> bool {
    let a_norm = if a.to_bits() == (-0.0f64).to_bits() {
        0.0f64
    } else {
        a
    };
    let b_norm = if b.to_bits() == (-0.0f64).to_bits() {
        0.0f64
    } else {
        b
    };
    a_norm.total_cmp(&b_norm) == Ordering::Equal
}
