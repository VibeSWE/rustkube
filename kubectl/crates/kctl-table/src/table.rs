//! Zero-allocation `kubectl`-style table formatting and `-o name` output.

use std::fmt::Write as _;

use kctl_dyndoc::{DynDoc, ScratchBuf};
use kctl_wire::{Table, TableCell, TableRow};

use crate::error::TableError;
use crate::fmt_util::{ScratchWriter, push_i64};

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
}

const _: () = assert!(core::mem::size_of::<TableFormatOptions<'static>>() <= 32);

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ColumnPlan {
    Namespace,
    Labels,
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
    if opts.show_labels {
        plan.push(ColumnPlan::Labels);
    }
}

fn kind_target(plan: &[ColumnPlan], table: &Table) -> Option<usize> {
    let mut fallback = None;
    for entry in plan {
        let ColumnPlan::Table(index) = *entry else {
            continue;
        };
        if fallback.is_none() {
            fallback = Some(index);
        }
        let Some(column) = table.column_definitions.get(index) else {
            continue;
        };
        if column.format.eq_ignore_ascii_case("name") || column.name.eq_ignore_ascii_case("name") {
            return Some(index);
        }
    }
    fallback
}

fn render_header(entry: ColumnPlan, table: &Table, buf: &mut ScratchBuf) {
    buf.reset();
    match entry {
        ColumnPlan::Namespace => buf.push_str("NAMESPACE"),
        ColumnPlan::Labels => buf.push_str("LABELS"),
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

fn render_labels(row: &TableRow, buf: &mut ScratchBuf, order: &mut Vec<usize>) {
    let Some(object) = row.object.as_ref() else {
        buf.push_str("<none>");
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
            let left_key = labels.get(*left).map_or("", |pair| pair.0.as_str());
            let right_key = labels.get(*right).map_or("", |pair| pair.0.as_str());
            left_key.cmp(right_key)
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
    let mut last_nonempty: Option<usize> = None;
    for (column, entry) in plan.iter().copied().enumerate() {
        if let Some(row_value) = row {
            render_cell(entry, context.target, row_value, context.opts, buf, order);
        } else {
            render_header(entry, context.table, buf);
        }
        if !buf.as_str().is_empty() {
            last_nonempty = Some(column);
        }
    }
    if let Some(last) = last_nonempty {
        for (column, entry) in plan.iter().copied().enumerate().take(last + 1) {
            if let Some(row_value) = row {
                render_cell(entry, context.target, row_value, context.opts, buf, order);
            } else {
                render_header(entry, context.table, buf);
            }
            out.push_str(buf.as_str());
            if column < last {
                let width = widths.get(column).copied().unwrap_or(0);
                let cell_width = buf.as_str().chars().count();
                let padding = width
                    .saturating_sub(cell_width)
                    .saturating_add(COLUMN_PADDING);
                for _ in 0..padding {
                    out.push_byte(b' ');
                }
            }
        }
    }
    out.push_byte(b'\n');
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
    let target = kind_target(&scratch.plan, table);
    if !opts.no_headers {
        for (slot, entry) in scratch.widths.iter_mut().zip(scratch.plan.iter().copied()) {
            render_header(entry, table, &mut scratch.buf);
            *slot = scratch.buf.as_str().chars().count();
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
            let width = scratch.buf.as_str().chars().count();
            if width > *slot {
                *slot = width;
            }
        }
    }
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
