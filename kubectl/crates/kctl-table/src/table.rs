//! Zero-allocation `kubectl`-style table formatting and `-o name` output.

use std::fmt::Write as _;

use kctl_dyndoc::{DynDoc, DynNode, NodeId, ScratchBuf, encode_node_json};
use kctl_wire::{Table, TableCell, TableRow};

use crate::error::TableError;
use crate::fmt_util::{ScratchWriter, push_i64};

#[inline]
fn display_width(text: &str) -> usize {
    if text.is_ascii() {
        text.len()
    } else {
        text.chars().count()
    }
}

#[inline]
fn push_spaces(out: &mut ScratchBuf, count: usize) {
    if count > 0 {
        let vec = out.as_mut_vec();
        let new_len = vec.len().saturating_add(count);
        vec.resize(new_len, b' ');
    }
}

#[inline]
fn finish_line(out: &mut ScratchBuf, line_start: usize) {
    let vec = out.as_mut_vec();
    while vec.len() > line_start {
        if vec.last() == Some(&b' ') {
            vec.pop();
        } else {
            break;
        }
    }
    vec.push(b'\n');
}

/// Minimum spaces between adjacent columns, matching upstream `tabwriter` padding.
const COLUMN_PADDING: usize = 3;
/// Retained capacity limit (bytes) for reusable scratch vectors.
const SCRATCH_RETAIN_BYTES: usize = 64 * 1024;

/// Options controlling [`format_table`] output.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct TableFormatOptions<'a> {
    /// Include columns with non-zero priority (`-o wide`).
    pub wide: bool,
    /// Suppress the uppercase header row.
    pub no_headers: bool,
    /// Append a `LABELS` column with sorted `k=v` pairs or `<none>`.
    pub show_labels: bool,
    /// Prefix the name column with `<resource>/` (`--show-kind`).
    pub show_kind: bool,
    /// Prepend a `NAMESPACE` column populated from row metadata.
    pub all_namespaces: bool,
    /// Explicit resource prefix for `show_kind`; derived from object kind when absent.
    pub kind_prefix: Option<&'a str>,
    /// Case-sensitive label keys rendered as additional columns (`-L`/`--label-columns`).
    pub label_columns: Option<&'a Vec<String>>,
}

const _: () = assert!(core::mem::size_of::<TableFormatOptions<'static>>() <= 32);

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ColumnPlan {
    Namespace,
    Labels,
    LabelColumn(usize),
    Table(usize),
}

/// Reusable scratch state for zero-allocation steady-state table formatting.
#[derive(Debug, Default)]
pub struct TableScratch {
    plan: Vec<ColumnPlan>,
    widths: Vec<usize>,
    order: Vec<usize>,
    buf: ScratchBuf,
}

impl TableScratch {
    /// Creates an empty scratch set without allocating.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            plan: Vec::new(),
            widths: Vec::new(),
            order: Vec::new(),
            buf: ScratchBuf::new(),
        }
    }

    /// Clears all reusable state and drops vectors/buffers retaining more than 64 KiB.
    pub fn reset(&mut self) {
        reset_vec(&mut self.plan);
        reset_vec(&mut self.widths);
        reset_vec(&mut self.order);
        self.buf.reset();
    }
}

fn reset_vec<T>(vec: &mut Vec<T>) {
    vec.clear();
    if vec.capacity().saturating_mul(core::mem::size_of::<T>()) > SCRATCH_RETAIN_BYTES {
        *vec = Vec::new();
    }
}

fn build_plan(table: &Table, opts: TableFormatOptions<'_>, plan: &mut Vec<ColumnPlan>) {
    plan.clear();
    if opts.all_namespaces {
        plan.push(ColumnPlan::Namespace);
    }
    for (index, column) in table.column_definitions.iter().enumerate() {
        let visible = if opts.wide {
            column.priority >= 0
        } else {
            column.priority == 0
        };
        if visible {
            plan.push(ColumnPlan::Table(index));
        }
    }
    if let Some(label_columns) = opts.label_columns {
        for index in 0..label_columns.len() {
            plan.push(ColumnPlan::LabelColumn(index));
        }
    }
    if opts.show_labels {
        plan.push(ColumnPlan::Labels);
    }
}

/// Matches upstream `cli-runtime/pkg/printers/tableprinter.go` (`decorateTable`):
/// `--show-kind` prefixes only the first `columnDefinitions` entry with
/// `format == "name"` and `type == "string"`, regardless of visibility, and never
/// falls back to another column.
fn kind_target(table: &Table) -> Option<usize> {
    table
        .column_definitions
        .iter()
        .position(|column| column.format == "name" && column.type_ == "string")
}

fn render_header(
    entry: ColumnPlan,
    table: &Table,
    opts: TableFormatOptions<'_>,
    buf: &mut ScratchBuf,
) {
    buf.reset();
    match entry {
        ColumnPlan::Namespace => buf.push_str("NAMESPACE"),
        ColumnPlan::Labels => buf.push_str("LABELS"),
        ColumnPlan::LabelColumn(index) => {
            if let Some(label) = opts.label_columns.and_then(|cols| cols.get(index)) {
                let name = label.rsplit('/').next().unwrap_or(label);
                for byte in name.bytes() {
                    buf.push_byte(byte.to_ascii_uppercase());
                }
            }
        }
        ColumnPlan::Table(index) => {
            if let Some(column) = table.column_definitions.get(index) {
                for byte in column.name.bytes() {
                    buf.push_byte(byte.to_ascii_uppercase());
                }
            }
        }
    }
}

fn write_kind_prefix(row: &TableRow, opts: TableFormatOptions<'_>, buf: &mut ScratchBuf) {
    if let Some(prefix) = opts.kind_prefix {
        if !prefix.is_empty() {
            buf.push_str(prefix);
            buf.push_byte(b'/');
        }
        return;
    }
    if let Some(object) = row.object.as_ref() {
        let kind = object.metadata.kind.as_str();
        if !kind.is_empty() {
            for byte in kind.bytes() {
                buf.push_byte(byte.to_ascii_lowercase());
            }
            buf.push_byte(b'/');
        }
    }
}

fn render_table_cell(cell: &TableCell, buf: &mut ScratchBuf) {
    match cell {
        TableCell::Null => {}
        TableCell::Bool(value) => buf.push_str(if *value { "true" } else { "false" }),
        TableCell::Int(value) => push_i64(*value, buf),
        TableCell::Float(value) => {
            let result = write!(ScratchWriter(buf), "{value}");
            if result.is_err() {
                buf.push_str("NaN");
            }
        }
        TableCell::Str(value) | TableCell::Json(value) => buf.push_str(value),
    }
}

/// Compares two `(key, value)` label pairs in upstream Kubernetes `labels.Set.String()`
/// order — lexicographical byte order of `"<key>=<value>"` — without heap allocation.
#[inline]
fn cmp_label_pair(left: (&str, &str), right: (&str, &str)) -> core::cmp::Ordering {
    left.0
        .bytes()
        .chain(core::iter::once(b'='))
        .chain(left.1.bytes())
        .cmp(
            right
                .0
                .bytes()
                .chain(core::iter::once(b'='))
                .chain(right.1.bytes()),
        )
}

fn render_labels(row: &TableRow, buf: &mut ScratchBuf, order: &mut Vec<usize>) {
    // Matches upstream `decorateTable`: rows without an object leave label columns empty.
    let Some(object) = row.object.as_ref() else {
        return;
    };
    let labels = object.metadata.metadata.labels.as_slice();
    if labels.is_empty() {
        buf.push_str("<none>");
        return;
    }
    order.clear();
    order.extend(0..labels.len());
    if labels.len() > 1 {
        order.sort_unstable_by(|left, right| {
            let left_pair = labels
                .get(*left)
                .map_or(("", ""), |(k, v)| (k.as_str(), v.as_str()));
            let right_pair = labels
                .get(*right)
                .map_or(("", ""), |(k, v)| (k.as_str(), v.as_str()));
            cmp_label_pair(left_pair, right_pair)
        });
    }
    let mut first = true;
    for index in order.iter() {
        let Some((key, value)) = labels.get(*index) else {
            continue;
        };
        if !first {
            buf.push_byte(b',');
        }
        first = false;
        buf.push_str(key.as_str());
        buf.push_byte(b'=');
        buf.push_str(value.as_str());
    }
}

fn render_cell(
    entry: ColumnPlan,
    target: Option<usize>,
    row: &TableRow,
    opts: TableFormatOptions<'_>,
    buf: &mut ScratchBuf,
    order: &mut Vec<usize>,
) {
    buf.reset();
    match entry {
        ColumnPlan::Namespace => {
            if let Some(object) = row.object.as_ref() {
                buf.push_str(object.metadata.metadata.namespace.as_str());
            }
        }
        ColumnPlan::Labels => render_labels(row, buf, order),
        ColumnPlan::LabelColumn(index) => {
            if let Some(key) = opts.label_columns.and_then(|cols| cols.get(index)) {
                if let Some(object) = row.object.as_ref() {
                    if let Some((_, value)) = object
                        .metadata
                        .metadata
                        .labels
                        .iter()
                        .find(|(candidate, _)| candidate == key)
                    {
                        buf.push_str(value.as_str());
                    }
                }
            }
        }
        ColumnPlan::Table(index) => {
            if opts.show_kind && target == Some(index) {
                write_kind_prefix(row, opts, buf);
            }
            if let Some(cell) = row.cells.get(index) {
                render_table_cell(cell, buf);
            }
        }
    }
}

struct LineContext<'a> {
    table: &'a Table,
    opts: TableFormatOptions<'a>,
    target: Option<usize>,
}

fn emit_line(
    context: &LineContext<'_>,
    row: Option<&TableRow>,
    scratch: &mut TableScratch,
    out: &mut ScratchBuf,
) {
    let TableScratch {
        plan,
        widths,
        order,
        buf,
    } = scratch;
    let line_start = out.len();
    let col_count = plan.len();
    for (column, entry) in plan.iter().copied().enumerate() {
        if let Some(row_value) = row {
            render_cell(entry, context.target, row_value, context.opts, buf, order);
        } else {
            render_header(entry, context.table, context.opts, buf);
        }
        let text = buf.as_str();
        out.push_str(text);
        if column + 1 < col_count {
            let width = widths.get(column).copied().unwrap_or(0);
            let cell_width = display_width(text);
            let padding = width
                .saturating_sub(cell_width)
                .saturating_add(COLUMN_PADDING);
            push_spaces(out, padding);
        }
    }
    finish_line(out, line_start);
}

/// Formats a Kubernetes `Table` in upstream-`kubectl` style, appending to `out`.
///
/// Standard mode prints `priority == 0` columns; `wide` prints all non-negative
/// priority columns. Headers are uppercased, columns are padded with at least
/// three spaces, and lines never carry trailing whitespace.
///
/// # Errors
/// Reserved for future table validation failures; current formatting never fails.
pub fn format_table(
    table: &Table,
    opts: TableFormatOptions<'_>,
    scratch: &mut TableScratch,
    out: &mut ScratchBuf,
) -> Result<(), TableError> {
    scratch.reset();
    build_plan(table, opts, &mut scratch.plan);
    if scratch.plan.is_empty() {
        return Ok(());
    }
    scratch.widths.resize(scratch.plan.len(), 0);
    let target = opts.show_kind.then(|| kind_target(table)).flatten();
    if !opts.no_headers {
        for (slot, entry) in scratch.widths.iter_mut().zip(scratch.plan.iter().copied()) {
            render_header(entry, table, opts, &mut scratch.buf);
            *slot = display_width(scratch.buf.as_str());
        }
    }
    for row in &table.rows {
        for (slot, entry) in scratch.widths.iter_mut().zip(scratch.plan.iter().copied()) {
            render_cell(
                entry,
                target,
                row,
                opts,
                &mut scratch.buf,
                &mut scratch.order,
            );
            let width = display_width(scratch.buf.as_str());
            if width > *slot {
                *slot = width;
            }
        }
    }
    let line_width = scratch
        .widths
        .iter()
        .copied()
        .sum::<usize>()
        .saturating_add(scratch.widths.len().saturating_mul(COLUMN_PADDING))
        .saturating_add(1);
    let total_lines = table
        .rows
        .len()
        .saturating_add(usize::from(!opts.no_headers));
    out.as_mut_vec()
        .reserve(total_lines.saturating_mul(line_width));
    let context = LineContext {
        table,
        opts,
        target,
    };
    if !opts.no_headers {
        emit_line(&context, None, scratch, out);
    }
    for row in &table.rows {
        emit_line(&context, Some(row), scratch, out);
    }
    Ok(())
}

fn build_plan_doc(
    doc: &DynDoc,
    columns: &[NodeId],
    opts: TableFormatOptions<'_>,
    plan: &mut Vec<ColumnPlan>,
) {
    plan.clear();
    if opts.all_namespaces {
        plan.push(ColumnPlan::Namespace);
    }
    for (index, &col_id) in columns.iter().enumerate() {
        let priority = doc
            .get_field(col_id, "priority")
            .and_then(|id| doc.as_i64(id))
            .unwrap_or(0);
        let visible = if opts.wide {
            priority >= 0
        } else {
            priority == 0
        };
        if visible {
            plan.push(ColumnPlan::Table(index));
        }
    }
    if let Some(label_columns) = opts.label_columns {
        for index in 0..label_columns.len() {
            plan.push(ColumnPlan::LabelColumn(index));
        }
    }
    if opts.show_labels {
        plan.push(ColumnPlan::Labels);
    }
}

fn kind_target_doc(doc: &DynDoc, columns: &[NodeId]) -> Option<usize> {
    columns.iter().position(|&col_id| {
        doc.get_field(col_id, "format")
            .and_then(|id| doc.as_str(id))
            == Some("name")
            && doc.get_field(col_id, "type").and_then(|id| doc.as_str(id)) == Some("string")
    })
}

fn render_header_doc(
    doc: &DynDoc,
    entry: ColumnPlan,
    columns: &[NodeId],
    opts: TableFormatOptions<'_>,
    buf: &mut ScratchBuf,
) {
    buf.reset();
    match entry {
        ColumnPlan::Namespace => buf.push_str("NAMESPACE"),
        ColumnPlan::Labels => buf.push_str("LABELS"),
        ColumnPlan::LabelColumn(index) => {
            if let Some(label) = opts.label_columns.and_then(|cols| cols.get(index)) {
                let name = label.rsplit('/').next().unwrap_or(label);
                for byte in name.bytes() {
                    buf.push_byte(byte.to_ascii_uppercase());
                }
            }
        }
        ColumnPlan::Table(index) => {
            if let Some(&col_id) = columns.get(index) {
                if let Some(name) = doc.get_field(col_id, "name").and_then(|id| doc.as_str(id)) {
                    for byte in name.bytes() {
                        buf.push_byte(byte.to_ascii_uppercase());
                    }
                }
            }
        }
    }
}

fn write_kind_prefix_doc(
    doc: &DynDoc,
    object_id: Option<NodeId>,
    opts: TableFormatOptions<'_>,
    buf: &mut ScratchBuf,
) {
    if let Some(prefix) = opts.kind_prefix {
        if !prefix.is_empty() {
            buf.push_str(prefix);
            buf.push_byte(b'/');
        }
        return;
    }
    if let Some(obj) = object_id {
        if let Some(kind) = doc.get_field(obj, "kind").and_then(|id| doc.as_str(id)) {
            if !kind.is_empty() {
                for byte in kind.bytes() {
                    buf.push_byte(byte.to_ascii_lowercase());
                }
                buf.push_byte(b'/');
            }
        }
    }
}

fn render_doc_cell_node(doc: &DynDoc, cell_id: NodeId, buf: &mut ScratchBuf) {
    match doc.node(cell_id).copied() {
        Some(DynNode::Null) | None => {}
        Some(DynNode::Bool(value)) => buf.push_str(if value { "true" } else { "false" }),
        Some(DynNode::Int(value)) => push_i64(value, buf),
        Some(DynNode::Float(value)) => {
            let result = write!(ScratchWriter(buf), "{value}");
            if result.is_err() {
                buf.push_str("NaN");
            }
        }
        Some(DynNode::Str(_)) => {
            if let Some(s) = doc.as_str(cell_id) {
                buf.push_str(s);
            }
        }
        Some(DynNode::Array { .. } | DynNode::Object { .. }) => {
            if encode_node_json(doc, cell_id, buf).is_err() {
                buf.push_str("<error>");
            }
        }
    }
}

fn render_doc_labels(
    doc: &DynDoc,
    object_id: Option<NodeId>,
    buf: &mut ScratchBuf,
    order: &mut Vec<usize>,
) {
    // Matches upstream `decorateTable`: rows without an object leave label columns empty.
    let Some(obj) = object_id else {
        return;
    };
    let Some(meta) = doc.get_field(obj, "metadata") else {
        buf.push_str("<none>");
        return;
    };
    let Some(labels_id) = doc.get_field(meta, "labels") else {
        buf.push_str("<none>");
        return;
    };
    let Some(entries) = doc.object(labels_id) else {
        buf.push_str("<none>");
        return;
    };
    if entries.is_empty() {
        buf.push_str("<none>");
        return;
    }
    order.clear();
    order.extend(0..entries.len());
    if entries.len() > 1 {
        order.sort_unstable_by(|left, right| {
            let left_pair = entries.get(*left).map_or(("", ""), |entry| {
                (doc.entry_key(entry), doc.as_str(entry.val).unwrap_or(""))
            });
            let right_pair = entries.get(*right).map_or(("", ""), |entry| {
                (doc.entry_key(entry), doc.as_str(entry.val).unwrap_or(""))
            });
            cmp_label_pair(left_pair, right_pair)
        });
    }
    let mut first = true;
    for index in order.iter() {
        let Some(entry) = entries.get(*index) else {
            continue;
        };
        let key = doc.entry_key(entry);
        let value = doc.as_str(entry.val).unwrap_or("");
        if !first {
            buf.push_byte(b',');
        }
        first = false;
        buf.push_str(key);
        buf.push_byte(b'=');
        buf.push_str(value);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_doc_cell(
    doc: &DynDoc,
    entry: ColumnPlan,
    target: Option<usize>,
    cells: &[NodeId],
    object_id: Option<NodeId>,
    opts: TableFormatOptions<'_>,
    buf: &mut ScratchBuf,
    order: &mut Vec<usize>,
) {
    buf.reset();
    match entry {
        ColumnPlan::Namespace => {
            if let Some(obj) = object_id {
                if let Some(ns) = doc
                    .get_field(obj, "metadata")
                    .and_then(|meta| doc.get_field(meta, "namespace"))
                    .and_then(|id| doc.as_str(id))
                {
                    buf.push_str(ns);
                }
            }
        }
        ColumnPlan::Labels => render_doc_labels(doc, object_id, buf, order),
        ColumnPlan::LabelColumn(index) => {
            if let Some(key) = opts.label_columns.and_then(|cols| cols.get(index)) {
                if let Some(obj) = object_id {
                    if let Some(val) = doc
                        .get_field(obj, "metadata")
                        .and_then(|meta| doc.get_field(meta, "labels"))
                        .and_then(|labels| doc.get_field(labels, key.as_str()))
                        .and_then(|id| doc.as_str(id))
                    {
                        buf.push_str(val);
                    }
                }
            }
        }
        ColumnPlan::Table(index) => {
            if opts.show_kind && target == Some(index) {
                write_kind_prefix_doc(doc, object_id, opts, buf);
            }
            if let Some(&cell_id) = cells.get(index) {
                render_doc_cell_node(doc, cell_id, buf);
            }
        }
    }
}

/// Formats a `meta.k8s.io/v1` `Table` [`DynDoc`] directly without materializing owned rows.
///
/// This zero-copy fast path matches [`format_table`] byte-for-byte while avoiding per-cell
/// `String` allocations and per-row object serialization.
///
/// # Errors
/// Reserved for future table validation failures; current formatting never fails.
#[allow(clippy::too_many_lines)]
pub fn format_table_doc(
    doc: &DynDoc,
    opts: TableFormatOptions<'_>,
    scratch: &mut TableScratch,
    out: &mut ScratchBuf,
) -> Result<(), TableError> {
    scratch.reset();
    let root = doc.root();
    let columns = doc
        .get_field(root, "columnDefinitions")
        .and_then(|id| doc.array(id))
        .unwrap_or(&[]);
    let rows = doc
        .get_field(root, "rows")
        .and_then(|id| doc.array(id))
        .unwrap_or(&[]);

    build_plan_doc(doc, columns, opts, &mut scratch.plan);
    if scratch.plan.is_empty() {
        return Ok(());
    }
    scratch.widths.resize(scratch.plan.len(), 0);
    let target = opts
        .show_kind
        .then(|| kind_target_doc(doc, columns))
        .flatten();
    let need_object = opts.all_namespaces
        || opts.show_labels
        || (target.is_some() && opts.kind_prefix.is_none())
        || opts.label_columns.is_some_and(|cols| !cols.is_empty());

    if !opts.no_headers {
        for (slot, entry) in scratch.widths.iter_mut().zip(scratch.plan.iter().copied()) {
            render_header_doc(doc, entry, columns, opts, &mut scratch.buf);
            *slot = display_width(scratch.buf.as_str());
        }
    }

    // Pass 1: measure column widths directly from DynDoc slices.
    for &row_id in rows {
        let cells = doc
            .get_field(row_id, "cells")
            .and_then(|id| doc.array(id))
            .unwrap_or(&[]);
        let object_id = if need_object {
            doc.get_field(row_id, "object")
                .filter(|&id| !doc.is_null(id))
        } else {
            None
        };
        for (slot, entry) in scratch.widths.iter_mut().zip(scratch.plan.iter().copied()) {
            let width = match entry {
                ColumnPlan::Table(index) if !(opts.show_kind && target == Some(index)) => {
                    match cells.get(index).copied() {
                        Some(cell_id) => match doc.as_str(cell_id) {
                            Some(s) => display_width(s),
                            None => {
                                scratch.buf.reset();
                                render_doc_cell_node(doc, cell_id, &mut scratch.buf);
                                display_width(scratch.buf.as_str())
                            }
                        },
                        None => 0,
                    }
                }
                _ => {
                    render_doc_cell(
                        doc,
                        entry,
                        target,
                        cells,
                        object_id,
                        opts,
                        &mut scratch.buf,
                        &mut scratch.order,
                    );
                    display_width(scratch.buf.as_str())
                }
            };
            if width > *slot {
                *slot = width;
            }
        }
    }

    let col_count = scratch.plan.len();
    let line_width = scratch
        .widths
        .iter()
        .copied()
        .sum::<usize>()
        .saturating_add(col_count.saturating_mul(COLUMN_PADDING))
        .saturating_add(1);
    let total_lines = rows.len().saturating_add(usize::from(!opts.no_headers));
    out.as_mut_vec()
        .reserve(total_lines.saturating_mul(line_width));

    // Pass 2: emit header + rows directly into `out`.
    if !opts.no_headers {
        let line_start = out.len();
        for (column, entry) in scratch.plan.iter().copied().enumerate() {
            render_header_doc(doc, entry, columns, opts, &mut scratch.buf);
            let text = scratch.buf.as_str();
            out.push_str(text);
            if column + 1 < col_count {
                let width = scratch.widths.get(column).copied().unwrap_or(0);
                let cell_width = display_width(text);
                let padding = width
                    .saturating_sub(cell_width)
                    .saturating_add(COLUMN_PADDING);
                push_spaces(out, padding);
            }
        }
        finish_line(out, line_start);
    }

    for &row_id in rows {
        let cells = doc
            .get_field(row_id, "cells")
            .and_then(|id| doc.array(id))
            .unwrap_or(&[]);
        let object_id = if need_object {
            doc.get_field(row_id, "object")
                .filter(|&id| !doc.is_null(id))
        } else {
            None
        };
        let line_start = out.len();
        for (column, entry) in scratch.plan.iter().copied().enumerate() {
            let cell_width = match entry {
                ColumnPlan::Table(index) if !(opts.show_kind && target == Some(index)) => {
                    match cells.get(index).copied() {
                        Some(cell_id) => match doc.as_str(cell_id) {
                            Some(s) => {
                                out.push_str(s);
                                display_width(s)
                            }
                            None => {
                                scratch.buf.reset();
                                render_doc_cell_node(doc, cell_id, &mut scratch.buf);
                                let text = scratch.buf.as_str();
                                out.push_str(text);
                                display_width(text)
                            }
                        },
                        None => 0,
                    }
                }
                _ => {
                    render_doc_cell(
                        doc,
                        entry,
                        target,
                        cells,
                        object_id,
                        opts,
                        &mut scratch.buf,
                        &mut scratch.order,
                    );
                    let text = scratch.buf.as_str();
                    out.push_str(text);
                    display_width(text)
                }
            };
            if column + 1 < col_count {
                let width = scratch.widths.get(column).copied().unwrap_or(0);
                let padding = width
                    .saturating_sub(cell_width)
                    .saturating_add(COLUMN_PADDING);
                push_spaces(out, padding);
            }
        }
        finish_line(out, line_start);
    }
    Ok(())
}

/// Formats documents as `-o name` lines (`<resource>/<metadata.name>\n`), appending to `out`.
pub fn format_name_list(docs: &[DynDoc], resource: &str, out: &mut ScratchBuf) {
    for doc in docs {
        let root = doc.root();
        let Some(metadata) = doc.get_field(root, "metadata") else {
            continue;
        };
        let Some(name) = doc
            .get_field(metadata, "name")
            .and_then(|node| doc.as_str(node))
        else {
            continue;
        };
        if !resource.is_empty() {
            out.push_str(resource);
            out.push_byte(b'/');
        }
        out.push_str(name);
        out.push_byte(b'\n');
    }
}
