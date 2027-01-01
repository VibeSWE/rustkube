//! Evaluation engine, reusable scratch buffers, and zero-allocation rendering.

use core::cmp::Ordering;
use core::fmt;

use kctl_dyndoc::{
    DynDoc, DynNode, NodeId, SCRATCH_MAX_RETAIN_BYTES, ScratchBuf, encode_node_json,
};

use crate::ast::{
    CompareOp, FilterExpr, LiteralValue, Operand, Part, PathExpr, PathRoot, SliceSpec, Step,
};
use crate::error::{QueryError, QueryErrorKind, err_cold};

/// Reusable evaluation buffers for compiled `jsonpath` expressions.
///
/// Warm the scratch by evaluating the same expression shape once; subsequent evaluations
/// reuse retained vectors without heap allocation.
#[derive(Debug, Default)]
pub struct QueryScratch {
    slots: Vec<EvalSlot>,
    pub(crate) widths: Vec<usize>,
}

impl QueryScratch {
    /// Creates an empty scratch set without allocating.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            widths: Vec::new(),
        }
    }

    /// Clears all scratch buffers while retaining capacities up to 64 KiB.
    pub fn reset(&mut self) {
        for slot in &mut self.slots {
            reset_vec(&mut slot.current);
            reset_vec(&mut slot.next);
            reset_vec(&mut slot.stack);
        }
        reset_vec(&mut self.widths);
    }

    pub(crate) fn slot_mut(&mut self, depth: usize) -> Result<&mut EvalSlot, QueryError> {
        while self.slots.len() <= depth {
            self.slots.push(EvalSlot::default());
        }
        self.slots.get_mut(depth).ok_or_else(|| {
            err_cold(
                QueryErrorKind::State,
                0,
                "evaluation slot could not be created",
            )
        })
    }

    pub(crate) fn take_current(&mut self, depth: usize) -> Result<Vec<NodeId>, QueryError> {
        let slot = self.slot_mut(depth)?;
        Ok(core::mem::take(&mut slot.current))
    }

    pub(crate) fn restore_current(
        &mut self,
        depth: usize,
        nodes: Vec<NodeId>,
    ) -> Result<(), QueryError> {
        let slot = self.slot_mut(depth)?;
        slot.current = nodes;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub(crate) struct EvalSlot {
    pub(crate) current: Vec<NodeId>,
    next: Vec<NodeId>,
    stack: Vec<NodeId>,
}

fn reset_vec<T>(vec: &mut Vec<T>) {
    if vec.capacity().saturating_mul(core::mem::size_of::<T>()) > SCRATCH_MAX_RETAIN_BYTES {
        *vec = Vec::new();
    } else {
        vec.clear();
    }
}

impl PathExpr {
    pub(crate) fn eval_from(
        &self,
        doc: &DynDoc,
        from: NodeId,
        scratch: &mut QueryScratch,
        depth: usize,
    ) -> Result<(), QueryError> {
        self.eval_from_with_missing_keys(doc, from, scratch, depth, true)
    }

    pub(crate) fn eval_from_with_missing_keys(
        &self,
        doc: &DynDoc,
        from: NodeId,
        scratch: &mut QueryScratch,
        depth: usize,
        allow_missing_keys: bool,
    ) -> Result<(), QueryError> {
        let start = match self.root {
            PathRoot::Root => doc.root(),
            PathRoot::Current => from,
        };
        if doc.node(start).is_none() {
            return Err(err_cold(
                QueryErrorKind::InvalidNode,
                0,
                "start node is not present in the document",
            ));
        }
        {
            let slot = scratch.slot_mut(depth)?;
            slot.current.clear();
            slot.next.clear();
            slot.stack.clear();
            slot.current.push(start);
        }
        for step in &self.steps {
            scratch.slot_mut(depth)?.next.clear();
            match step {
                Step::Field(name) => step_field(name, doc, scratch, depth, allow_missing_keys)?,
                Step::Wildcard => step_wildcard(doc, scratch, depth)?,
                Step::Index(index) => step_index(*index, doc, scratch, depth)?,
                Step::Slice(spec) => step_slice(*spec, doc, scratch, depth)?,
                Step::RecursiveField(name) => {
                    step_recursive_field(name, doc, scratch, depth)?;
                }
                Step::RecursiveWildcard => step_recursive_wildcard(doc, scratch, depth)?,
                Step::Filter(expr) => step_filter(expr, doc, scratch, depth, allow_missing_keys)?,
            }
            let slot = scratch.slot_mut(depth)?;
            core::mem::swap(&mut slot.current, &mut slot.next);
            slot.next.clear();
        }
        Ok(())
    }
}

fn current_at(
    scratch: &mut QueryScratch,
    depth: usize,
    index: usize,
) -> Result<Option<NodeId>, QueryError> {
    Ok(scratch.slot_mut(depth)?.current.get(index).copied())
}

fn step_field(
    name: &str,
    doc: &DynDoc,
    scratch: &mut QueryScratch,
    depth: usize,
    allow_missing_keys: bool,
) -> Result<(), QueryError> {
    let count = scratch.slot_mut(depth)?.current.len();
    if count == 0 {
        return Ok(());
    }
    for index in 0..count {
        let Some(node) = current_at(scratch, depth, index)? else {
            continue;
        };
        if let Some(found) = doc.get_field(node, name) {
            scratch.slot_mut(depth)?.next.push(found);
        }
    }
    if !allow_missing_keys && scratch.slot_mut(depth)?.next.is_empty() {
        return Err(err_cold(
            QueryErrorKind::MissingKey,
            0,
            format!("{name} is not found"),
        ));
    }
    Ok(())
}

fn step_wildcard(doc: &DynDoc, scratch: &mut QueryScratch, depth: usize) -> Result<(), QueryError> {
    let count = scratch.slot_mut(depth)?.current.len();
    for index in 0..count {
        let Some(node) = current_at(scratch, depth, index)? else {
            continue;
        };
        match doc.node(node) {
            Some(DynNode::Array { .. }) => {
                if let Some(items) = doc.array(node) {
                    scratch.slot_mut(depth)?.next.extend_from_slice(items);
                }
            }
            Some(DynNode::Object { .. }) => {
                if let Some(entries) = doc.object(node) {
                    let slot = scratch.slot_mut(depth)?;
                    for entry in entries {
                        slot.next.push(entry.val);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn step_index(
    index: i64,
    doc: &DynDoc,
    scratch: &mut QueryScratch,
    depth: usize,
) -> Result<(), QueryError> {
    let count = scratch.slot_mut(depth)?.current.len();
    for current_index in 0..count {
        let Some(node) = current_at(scratch, depth, current_index)? else {
            continue;
        };
        let Some(items) = doc.array(node) else {
            continue;
        };
        if let Some(resolved) = resolve_index(items.len(), index) {
            if let Some(&child) = items.get(resolved) {
                scratch.slot_mut(depth)?.next.push(child);
            }
        }
    }
    Ok(())
}

fn step_slice(
    spec: SliceSpec,
    doc: &DynDoc,
    scratch: &mut QueryScratch,
    depth: usize,
) -> Result<(), QueryError> {
    let count = scratch.slot_mut(depth)?.current.len();
    for current_index in 0..count {
        let Some(node) = current_at(scratch, depth, current_index)? else {
            continue;
        };
        let Some(items) = doc.array(node) else {
            continue;
        };
        let (start, end, stride) = slice_bounds(items.len(), spec);
        if stride == 0 {
            continue;
        }
        let mut index = start;
        while index < end {
            if let Some(&child) = items.get(index) {
                scratch.slot_mut(depth)?.next.push(child);
            }
            index = index.saturating_add(stride);
        }
    }
    Ok(())
}

fn step_recursive_field(
    name: &str,
    doc: &DynDoc,
    scratch: &mut QueryScratch,
    depth: usize,
) -> Result<(), QueryError> {
    let count = scratch.slot_mut(depth)?.current.len();
    for current_index in 0..count {
        let Some(start) = current_at(scratch, depth, current_index)? else {
            continue;
        };
        {
            let slot = scratch.slot_mut(depth)?;
            slot.stack.clear();
            slot.stack.push(start);
        }
        while let Some(node) = scratch.slot_mut(depth)?.stack.pop() {
            match doc.node(node) {
                Some(DynNode::Object { .. }) => {
                    if let Some(found) = doc.get_field(node, name) {
                        scratch.slot_mut(depth)?.next.push(found);
                    }
                    if let Some(entries) = doc.object(node) {
                        let slot = scratch.slot_mut(depth)?;
                        for entry in entries.iter().rev() {
                            slot.stack.push(entry.val);
                        }
                    }
                }
                Some(DynNode::Array { .. }) => {
                    if let Some(items) = doc.array(node) {
                        let slot = scratch.slot_mut(depth)?;
                        for &child in items.iter().rev() {
                            slot.stack.push(child);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn step_recursive_wildcard(
    doc: &DynDoc,
    scratch: &mut QueryScratch,
    depth: usize,
) -> Result<(), QueryError> {
    let count = scratch.slot_mut(depth)?.current.len();
    for current_index in 0..count {
        let Some(start) = current_at(scratch, depth, current_index)? else {
            continue;
        };
        {
            let slot = scratch.slot_mut(depth)?;
            slot.stack.clear();
            slot.stack.push(start);
        }
        while let Some(node) = scratch.slot_mut(depth)?.stack.pop() {
            match doc.node(node) {
                Some(DynNode::Object { .. }) => {
                    if let Some(entries) = doc.object(node) {
                        let slot = scratch.slot_mut(depth)?;
                        for entry in entries {
                            slot.next.push(entry.val);
                        }
                        for entry in entries.iter().rev() {
                            slot.stack.push(entry.val);
                        }
                    }
                }
                Some(DynNode::Array { .. }) => {
                    if let Some(items) = doc.array(node) {
                        let slot = scratch.slot_mut(depth)?;
                        slot.next.extend_from_slice(items);
                        for &child in items.iter().rev() {
                            slot.stack.push(child);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn step_filter(
    expr: &FilterExpr,
    doc: &DynDoc,
    scratch: &mut QueryScratch,
    depth: usize,
    allow_missing_keys: bool,
) -> Result<(), QueryError> {
    let matches = |child, scratch: &mut QueryScratch| {
        // client-go evalFilter treats a bare path as an existence check,
        // even in strict mode. A false, zero, empty or null value exists.
        if let FilterExpr::Truthy(Operand::Path(path)) = expr {
            path.eval_from(doc, child, scratch, depth + 1)?;
            return Ok(!scratch.slot_mut(depth + 1)?.current.is_empty());
        }
        eval_filter(expr, doc, child, scratch, depth + 1, allow_missing_keys)
    };
    let count = scratch.slot_mut(depth)?.current.len();
    for index in 0..count {
        let Some(node) = current_at(scratch, depth, index)? else {
            continue;
        };
        if let Some(items) = doc.array(node) {
            for &child in items {
                if matches(child, scratch)? {
                    scratch.slot_mut(depth)?.next.push(child);
                }
            }
        } else if let Some(entries) = doc.object(node) {
            for entry in entries {
                let child = entry.val;
                if matches(child, scratch)? {
                    scratch.slot_mut(depth)?.next.push(child);
                }
            }
        }
    }
    Ok(())
}

fn resolve_index(len: usize, index: i64) -> Option<usize> {
    let len_i64 = i64::try_from(len).ok()?;
    let resolved = if index < 0 {
        len_i64.checked_add(index)?
    } else {
        index
    };
    if resolved < 0 {
        return None;
    }
    let resolved = usize::try_from(resolved).ok()?;
    (resolved < len).then_some(resolved)
}

fn normalize_bound(value: Option<i64>, default: i64, len: i64) -> i64 {
    match value {
        Some(raw) if raw < 0 => len.saturating_add(raw).clamp(0, len),
        Some(raw) => raw.clamp(0, len),
        None => default,
    }
}

fn slice_bounds(len: usize, spec: SliceSpec) -> (usize, usize, usize) {
    let len_i64 = i64::try_from(len).unwrap_or(i64::MAX);
    let start = normalize_bound(spec.start, 0, len_i64);
    let end = normalize_bound(spec.end, len_i64, len_i64);
    let stride = spec.step.unwrap_or(1).max(1);
    let start = usize::try_from(start).unwrap_or(0);
    let end = usize::try_from(end).unwrap_or(0);
    let stride = usize::try_from(stride).unwrap_or(1);
    if end <= start {
        (start, start, stride)
    } else {
        (start, end, stride)
    }
}

fn eval_filter(
    expr: &FilterExpr,
    doc: &DynDoc,
    candidate: NodeId,
    scratch: &mut QueryScratch,
    depth: usize,
    allow_missing_keys: bool,
) -> Result<bool, QueryError> {
    match expr {
        FilterExpr::Or(left, right) => {
            Ok(
                eval_filter(left, doc, candidate, scratch, depth, allow_missing_keys)?
                    || eval_filter(right, doc, candidate, scratch, depth, allow_missing_keys)?,
            )
        }
        FilterExpr::And(left, right) => {
            Ok(
                eval_filter(left, doc, candidate, scratch, depth, allow_missing_keys)?
                    && eval_filter(right, doc, candidate, scratch, depth, allow_missing_keys)?,
            )
        }
        FilterExpr::Not(inner) => Ok(!eval_filter(
            inner,
            doc,
            candidate,
            scratch,
            depth,
            allow_missing_keys,
        )?),
        FilterExpr::Compare { left, op, right } => {
            let left_value =
                eval_operand(left, doc, candidate, scratch, depth, allow_missing_keys)?;
            if left_value.is_none() {
                return Ok(false);
            }
            let right_value =
                eval_operand(right, doc, candidate, scratch, depth, allow_missing_keys)?;
            Ok(right_value.is_some() && compare_filter(*op, left_value, right_value))
        }
        FilterExpr::Truthy(operand) => {
            let value = eval_operand(operand, doc, candidate, scratch, depth, allow_missing_keys)?;
            Ok(value.is_some_and(ValueRef::is_truthy))
        }
    }
}

fn eval_operand<'a>(
    operand: &'a Operand,
    doc: &'a DynDoc,
    candidate: NodeId,
    scratch: &mut QueryScratch,
    depth: usize,
    allow_missing_keys: bool,
) -> Result<Option<ValueRef<'a>>, QueryError> {
    match operand {
        Operand::Literal(literal) => Ok(Some(match literal {
            LiteralValue::Null => ValueRef::Null,
            LiteralValue::Bool(value) => ValueRef::Bool(*value),
            LiteralValue::Int(value) => ValueRef::Int(*value),
            LiteralValue::Float(value) => ValueRef::Float(*value),
            LiteralValue::Str(text) => ValueRef::Str(text.as_str()),
        })),
        Operand::Path(path) => {
            path.eval_from_with_missing_keys(doc, candidate, scratch, depth, allow_missing_keys)?;
            let first = scratch.slot_mut(depth)?.current.first().copied();
            Ok(first.map(|node| node_value(doc, node)))
        }
    }
}

#[derive(Copy, Clone, Debug)]
enum ValueRef<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(&'a str),
    Other,
}

impl ValueRef<'_> {
    fn is_truthy(self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(value) => value,
            Self::Int(value) => value != 0,
            Self::Float(value) => value
                .partial_cmp(&0.0)
                .is_some_and(|ordering| ordering != Ordering::Equal),
            Self::Str(text) => !text.is_empty(),
            Self::Other => true,
        }
    }
}

fn node_value<'a>(doc: &'a DynDoc, node: NodeId) -> ValueRef<'a> {
    match doc.node(node) {
        Some(DynNode::Null) | None => ValueRef::Null,
        Some(DynNode::Bool(value)) => ValueRef::Bool(*value),
        Some(DynNode::Int(value)) => ValueRef::Int(*value),
        Some(DynNode::Float(value)) => ValueRef::Float(*value),
        Some(DynNode::Str(span)) => ValueRef::Str(doc.str_span(*span)),
        Some(DynNode::Array { .. } | DynNode::Object { .. }) => ValueRef::Other,
    }
}

fn values_equal(left: Option<ValueRef<'_>>, right: Option<ValueRef<'_>>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(a), Some(b)) => match (a, b) {
            (ValueRef::Null, ValueRef::Null) => true,
            (ValueRef::Bool(x), ValueRef::Bool(y)) => x == y,
            (ValueRef::Int(x), ValueRef::Int(y)) => x == y,
            (ValueRef::Str(x), ValueRef::Str(y)) => x == y,
            (ValueRef::Int(x), ValueRef::Float(y)) => {
                (x as f64).partial_cmp(&y) == Some(Ordering::Equal)
            }
            (ValueRef::Float(x), ValueRef::Int(y)) => {
                x.partial_cmp(&(y as f64)) == Some(Ordering::Equal)
            }
            (ValueRef::Float(x), ValueRef::Float(y)) => x.partial_cmp(&y) == Some(Ordering::Equal),
            _ => false,
        },
        _ => false,
    }
}

fn order_values(left: ValueRef<'_>, right: ValueRef<'_>) -> Option<Ordering> {
    match (left, right) {
        (ValueRef::Int(x), ValueRef::Int(y)) => Some(x.cmp(&y)),
        (ValueRef::Float(x), ValueRef::Float(y)) => x.partial_cmp(&y),
        (ValueRef::Int(x), ValueRef::Float(y)) => (x as f64).partial_cmp(&y),
        (ValueRef::Float(x), ValueRef::Int(y)) => x.partial_cmp(&(y as f64)),
        (ValueRef::Str(x), ValueRef::Str(y)) => Some(x.cmp(y)),
        (ValueRef::Bool(x), ValueRef::Bool(y)) => Some(x.cmp(&y)),
        (ValueRef::Null, ValueRef::Null) => Some(Ordering::Equal),
        _ => None,
    }
}

fn compare_filter(op: CompareOp, left: Option<ValueRef<'_>>, right: Option<ValueRef<'_>>) -> bool {
    match op {
        CompareOp::Eq => values_equal(left, right),
        CompareOp::Ne => !values_equal(left, right),
        CompareOp::Lt => {
            matches!(ordered(left, right), Some(Ordering::Less))
        }
        CompareOp::Le => {
            matches!(ordered(left, right), Some(Ordering::Less | Ordering::Equal))
        }
        CompareOp::Gt => {
            matches!(ordered(left, right), Some(Ordering::Greater))
        }
        CompareOp::Ge => {
            matches!(
                ordered(left, right),
                Some(Ordering::Greater | Ordering::Equal)
            )
        }
    }
}

fn ordered(left: Option<ValueRef<'_>>, right: Option<ValueRef<'_>>) -> Option<Ordering> {
    match (left, right) {
        (Some(a), Some(b)) => order_values(a, b),
        _ => None,
    }
}

/// Byte/character sink used to render values directly without intermediate strings.
pub(crate) trait TextSink {
    fn push_text(&mut self, text: &str);
    fn push_byte(&mut self, byte: u8);
}

impl TextSink for ScratchBuf {
    fn push_text(&mut self, text: &str) {
        self.push_str(text);
    }

    fn push_byte(&mut self, byte: u8) {
        self.push_byte(byte);
    }
}

/// Sink that measures the rendered character width of a value.
pub(crate) struct WidthSink {
    pub(crate) width: usize,
}

impl WidthSink {
    pub(crate) const fn new() -> Self {
        Self { width: 0 }
    }
}

impl TextSink for WidthSink {
    fn push_text(&mut self, text: &str) {
        self.width = self.width.saturating_add(text.chars().count());
    }

    fn push_byte(&mut self, _byte: u8) {
        self.width = self.width.saturating_add(1);
    }
}

/// Sink that forwards bytes to a [`ScratchBuf`] while measuring character width.
pub(crate) struct OutputSink<'a> {
    out: &'a mut ScratchBuf,
    width: usize,
}

impl<'a> OutputSink<'a> {
    pub(crate) fn new(out: &'a mut ScratchBuf) -> Self {
        Self { out, width: 0 }
    }

    pub(crate) const fn width(&self) -> usize {
        self.width
    }
}

impl TextSink for OutputSink<'_> {
    fn push_text(&mut self, text: &str) {
        self.out.push_str(text);
        self.width = self.width.saturating_add(text.chars().count());
    }

    fn push_byte(&mut self, byte: u8) {
        self.out.push_byte(byte);
        self.width = self.width.saturating_add(1);
    }
}

struct StackWriter {
    buf: [u8; 512],
    len: usize,
}

impl StackWriter {
    const fn new() -> Self {
        Self {
            buf: [0u8; 512],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

impl fmt::Write for StackWriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let bytes = text.as_bytes();
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return Err(fmt::Error);
        };
        if end > self.buf.len() {
            return Err(fmt::Error);
        }
        let Some(dst) = self.buf.get_mut(self.len..end) else {
            return Err(fmt::Error);
        };
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

fn write_formatted<S: TextSink>(sink: &mut S, args: fmt::Arguments<'_>) {
    let mut writer = StackWriter::new();
    if fmt::write(&mut writer, args).is_ok() {
        if let Ok(text) = core::str::from_utf8(writer.as_bytes()) {
            sink.push_text(text);
        }
    }
}

/// Renders one node's scalar value into `sink`; null and container nodes render as empty.
pub(crate) fn write_node_value<S: TextSink>(doc: &DynDoc, node: NodeId, sink: &mut S) {
    match doc.node(node) {
        Some(DynNode::Bool(true)) => sink.push_text("true"),
        Some(DynNode::Bool(false)) => sink.push_text("false"),
        Some(DynNode::Int(value)) => write_formatted(sink, format_args!("{value}")),
        Some(DynNode::Float(value)) => {
            if value.is_finite() {
                write_formatted(sink, format_args!("{value}"));
            } else {
                sink.push_text("null");
            }
        }
        Some(DynNode::Str(span)) => sink.push_text(doc.str_span(*span)),
        Some(DynNode::Null | DynNode::Array { .. } | DynNode::Object { .. }) | None => {}
    }
}

/// Renders selected nodes joined by single spaces, JSON-encoding objects and arrays.
pub(crate) fn render_results(
    doc: &DynDoc,
    nodes: &[NodeId],
    out: &mut ScratchBuf,
) -> Result<(), QueryError> {
    for (index, &node) in nodes.iter().enumerate() {
        if index > 0 {
            out.push_byte(b' ');
        }
        match doc.node(node) {
            Some(DynNode::Array { .. } | DynNode::Object { .. }) => {
                encode_node_json(doc, node, out).map_err(|error| {
                    err_cold(
                        QueryErrorKind::InvalidNode,
                        0,
                        format!("failed to encode jsonpath node: {error}"),
                    )
                })?;
            }
            _ => write_node_value(doc, node, out),
        }
    }
    Ok(())
}

/// Renders one custom-columns cell, using `<none>` when no non-null value exists.
pub(crate) fn write_cell<S: TextSink>(doc: &DynDoc, nodes: &[NodeId], sink: &mut S) {
    let mut wrote_any = false;
    let mut first = true;
    for &node in nodes {
        if matches!(doc.node(node), Some(DynNode::Null) | None) {
            continue;
        }
        if !first {
            sink.push_byte(b',');
        }
        write_node_value(doc, node, sink);
        wrote_any = true;
        first = false;
    }
    if !wrote_any {
        sink.push_text("<none>");
    }
}

/// Executes compiled template parts from `from`, appending rendered output to `out`.
pub(crate) fn execute_parts(
    parts: &[Part],
    doc: &DynDoc,
    from: NodeId,
    scratch: &mut QueryScratch,
    out: &mut ScratchBuf,
    depth: usize,
    allow_missing_keys: bool,
) -> Result<(), QueryError> {
    for part in parts {
        match part {
            Part::Literal(text) => out.push_str(text),
            Part::Expr(path) => {
                path.eval_from_with_missing_keys(doc, from, scratch, depth, allow_missing_keys)?;
                let slot = scratch.slot_mut(depth)?;
                render_results(doc, &slot.current, out)?;
            }
            Part::Range { source, body } => {
                source.eval_from_with_missing_keys(
                    doc,
                    from,
                    scratch,
                    depth,
                    allow_missing_keys,
                )?;
                let source_nodes = scratch.take_current(depth)?;
                let mut outcome: Result<(), QueryError> = Ok(());
                for &item in &source_nodes {
                    if let Err(error) =
                        execute_parts(body, doc, item, scratch, out, depth + 1, allow_missing_keys)
                    {
                        outcome = Err(error);
                        break;
                    }
                }
                scratch.restore_current(depth, source_nodes)?;
                outcome?;
            }
        }
    }
    Ok(())
}
