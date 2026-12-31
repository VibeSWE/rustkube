//! `-o custom-columns` and `-o custom-columns-file` compiler and aligned formatter.

use kctl_dyndoc::{DynDoc, DynNode, NodeId, ScratchBuf};

use crate::ast::PathExpr;
use crate::error::{QueryError, QueryErrorKind, err_cold};
use crate::eval::{OutputSink, QueryScratch, WidthSink, write_cell};
use crate::parser::parse_path_expression_maybe_braced;

/// Compiled custom-columns specification ready for repeated formatting.
#[derive(Debug, Clone)]
pub struct CustomColumns {
    columns: Vec<CustomColumn>,
}

#[derive(Debug, Clone)]
struct CustomColumn {
    header: String,
    path: PathExpr,
}

impl CustomColumns {
    /// Compiles a comma-separated `HEADER:JSONPATH` custom-columns specification.
    ///
    /// # Errors
    /// Returns a cold [`QueryError`] when a column is malformed or its path cannot compile.
    pub fn parse(spec: &str) -> Result<Self, QueryError> {
        let segments = split_segments(spec, false);
        Self::build(&segments)
    }

    /// Compiles a two-line kubectl template or a list of `HEADER:path` entries.
    /// The latter also permits comments and blank lines.
    ///
    /// # Errors
    /// Returns a cold [`QueryError`] when a column is malformed or its path cannot compile.
    pub fn parse_file(content: &str) -> Result<Self, QueryError> {
        let template = file_template(content)?;
        let segments = split_segments(&template, true);
        Self::build(&segments)
    }

    /// Validates a custom-columns template file and normalizes it into an equivalent inline
    /// comma-separated `HEADER:JSONPATH` specification suitable for [`Self::parse`].
    ///
    /// # Errors
    /// Returns a cold [`QueryError`] when a column is malformed or its path cannot compile.
    pub fn parse_file_to_spec(content: &str) -> Result<String, QueryError> {
        let template = file_template(content)?;
        let segments = split_segments(&template, true);
        let _ = Self::build(&segments)?;
        Ok(segments.join(","))
    }

    fn build(segments: &[&str]) -> Result<Self, QueryError> {
        if segments.is_empty() {
            return Err(err_cold(
                QueryErrorKind::InvalidColumns,
                0,
                "custom-columns specification contains no columns",
            ));
        }
        let mut columns = Vec::with_capacity(segments.len());
        for (index, segment) in segments.iter().enumerate() {
            let Some((header_raw, expr_raw)) = segment.split_once(':') else {
                return Err(err_cold(
                    QueryErrorKind::InvalidColumns,
                    index,
                    format!("column `{segment}` is missing `:` separator"),
                ));
            };
            let header = header_raw.trim();
            let expr = expr_raw.trim();
            if header.is_empty() {
                return Err(err_cold(
                    QueryErrorKind::InvalidColumns,
                    index,
                    "column header must not be empty",
                ));
            }
            if expr.is_empty() {
                return Err(err_cold(
                    QueryErrorKind::InvalidColumns,
                    index,
                    format!("column `{header}` is missing a jsonpath expression"),
                ));
            }
            let path = parse_path_expression_maybe_braced(expr)?;
            columns.push(CustomColumn {
                header: header.to_owned(),
                path,
            });
        }
        Ok(Self { columns })
    }

    /// Formats the aligned table or rows into `out`, appending to existing contents.
    ///
    /// Missing values render as `<none>`. When `no_headers` is `true`, the header row is
    /// omitted and column widths are computed from data rows only.
    ///
    /// # Errors
    /// Returns a cold [`QueryError`] when a column path cannot be evaluated.
    pub fn format(
        &self,
        doc: &DynDoc,
        scratch: &mut QueryScratch,
        out: &mut ScratchBuf,
        no_headers: bool,
    ) -> Result<(), QueryError> {
        let mut widths = core::mem::take(&mut scratch.widths);
        let outcome = self.format_with_widths(doc, scratch, out, no_headers, &mut widths);
        scratch.widths = widths;
        outcome
    }

    /// Convenience formatter that creates a temporary [`QueryScratch`].
    ///
    /// # Errors
    /// Returns a cold [`QueryError`] when a column path cannot be evaluated.
    pub fn print(
        &self,
        doc: &DynDoc,
        out: &mut ScratchBuf,
        no_headers: bool,
    ) -> Result<(), QueryError> {
        let mut scratch = QueryScratch::new();
        self.format(doc, &mut scratch, out, no_headers)
    }

    fn format_with_widths(
        &self,
        doc: &DynDoc,
        scratch: &mut QueryScratch,
        out: &mut ScratchBuf,
        no_headers: bool,
        widths: &mut Vec<usize>,
    ) -> Result<(), QueryError> {
        let rows = rows_for(doc);
        widths.clear();
        widths.resize(self.columns.len(), 0);
        if !no_headers {
            for (index, column) in self.columns.iter().enumerate() {
                if let Some(slot) = widths.get_mut(index) {
                    *slot = column.header.chars().count();
                }
            }
        }
        self.measure_rows(doc, rows, scratch, widths)?;
        if !no_headers {
            self.write_header(out, widths);
        }
        self.write_rows(doc, rows, scratch, out, widths)?;
        Ok(())
    }

    fn measure_rows(
        &self,
        doc: &DynDoc,
        rows: Rows<'_>,
        scratch: &mut QueryScratch,
        widths: &mut [usize],
    ) -> Result<(), QueryError> {
        for_each_row(rows, |row| {
            for (index, column) in self.columns.iter().enumerate() {
                column.path.eval_from(doc, row, scratch, 0)?;
                let mut sink = WidthSink::new();
                {
                    let slot = scratch.slot_mut(0)?;
                    write_cell(doc, &slot.current, &mut sink);
                }
                if let Some(slot) = widths.get_mut(index) {
                    if sink.width > *slot {
                        *slot = sink.width;
                    }
                }
            }
            Ok(())
        })
    }

    fn write_header(&self, out: &mut ScratchBuf, widths: &[usize]) {
        for (index, column) in self.columns.iter().enumerate() {
            out.push_str(&column.header);
            let cell_width = column.header.chars().count();
            let column_width = widths.get(index).copied().unwrap_or(cell_width);
            write_padding(
                out,
                column_width,
                cell_width,
                index.saturating_add(1) == self.columns.len(),
            );
        }
        out.push_byte(b'\n');
    }

    fn write_rows(
        &self,
        doc: &DynDoc,
        rows: Rows<'_>,
        scratch: &mut QueryScratch,
        out: &mut ScratchBuf,
        widths: &[usize],
    ) -> Result<(), QueryError> {
        for_each_row(rows, |row| {
            for (index, column) in self.columns.iter().enumerate() {
                column.path.eval_from(doc, row, scratch, 0)?;
                let cell_width = {
                    let slot = scratch.slot_mut(0)?;
                    let mut sink = OutputSink::new(out);
                    write_cell(doc, &slot.current, &mut sink);
                    sink.width()
                };
                let column_width = widths.get(index).copied().unwrap_or(cell_width);
                write_padding(
                    out,
                    column_width,
                    cell_width,
                    index.saturating_add(1) == self.columns.len(),
                );
            }
            out.push_byte(b'\n');
            Ok(())
        })
    }
}

#[derive(Copy, Clone)]
enum Rows<'a> {
    Slice(&'a [NodeId]),
    One(NodeId),
    Empty,
}

fn rows_for(doc: &DynDoc) -> Rows<'_> {
    let root = doc.root();
    let Some(node) = doc.node(root) else {
        return Rows::Empty;
    };
    match node {
        DynNode::Array { .. } => doc.array(root).map_or(Rows::Empty, Rows::Slice),
        DynNode::Object { .. } => {
            if let Some(items_id) = doc.get_field(root, "items") {
                if let Some(items) = doc.array(items_id) {
                    return Rows::Slice(items);
                }
            }
            Rows::One(root)
        }
        DynNode::Null => Rows::Empty,
        _ => Rows::One(root),
    }
}

fn for_each_row<F>(rows: Rows<'_>, mut visit: F) -> Result<(), QueryError>
where
    F: FnMut(NodeId) -> Result<(), QueryError>,
{
    match rows {
        Rows::Slice(items) => {
            for &item in items {
                visit(item)?;
            }
        }
        Rows::One(item) => visit(item)?,
        Rows::Empty => {}
    }
    Ok(())
}

fn write_padding(out: &mut ScratchBuf, column_width: usize, cell_width: usize, is_last: bool) {
    if is_last {
        return;
    }
    let spaces = column_width.saturating_sub(cell_width).saturating_add(3);
    for _ in 0..spaces {
        out.push_byte(b' ');
    }
}

fn push_segment<'a>(segments: &mut Vec<&'a str>, segment: &'a str) {
    let trimmed = segment.trim();
    if !trimmed.is_empty() {
        segments.push(trimmed);
    }
}

/// `NewCustomColumnsPrinterFromTemplate` uses two whitespace-separated
/// rows. Keep support for the original inline format in template files.
fn file_template(content: &str) -> Result<std::borrow::Cow<'_, str>, QueryError> {
    let mut lines = content.lines();
    let headers = lines.next().unwrap_or_default().trim();
    if headers.is_empty() || headers.starts_with('#') || headers.contains(':') {
        return Ok(std::borrow::Cow::Borrowed(content));
    }
    let fields = lines.next().ok_or_else(|| err_cold(
        QueryErrorKind::InvalidColumns, 0, "invalid template, missing spec line. Expected format is one line of space separated headers, one line of space separated column specs."
    ))?;
    let header_count = headers.split_whitespace().count();
    let field_count = fields.split_whitespace().count();
    if header_count != field_count {
        return Err(err_cold(
            QueryErrorKind::InvalidColumns,
            0,
            format!(
                "number of headers ({header_count}) and field specifications ({field_count}) don't match"
            ),
        ));
    }
    let mut inline = String::with_capacity(headers.len() + fields.len() + 1);
    for (index, (header, field)) in headers
        .split_whitespace()
        .zip(fields.split_whitespace())
        .enumerate()
    {
        if !inline.is_empty() {
            inline.push(',');
        }
        inline.push_str(header);
        inline.push(':');
        let expr = field
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(field);
        if expr.is_empty() || expr.contains(['{', '}']) {
            return Err(err_cold(
                QueryErrorKind::InvalidColumns,
                index,
                "unexpected path string, expected a 'name1.name2' or '.name1.name2' or '{name1.name2}' or '{.name1.name2}'",
            ));
        }
        if !expr.starts_with('.') {
            inline.push('.');
        }
        inline.push_str(expr);
    }
    Ok(std::borrow::Cow::Owned(inline))
}

fn split_segments(spec: &str, file_mode: bool) -> Vec<&str> {
    let bytes = spec.as_bytes();
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut pos = 0usize;
    let mut quote: Option<u8> = None;
    let mut bracket_depth = 0usize;
    while let Some(&byte) = bytes.get(pos) {
        if let Some(active) = quote {
            if byte == b'\\' {
                let escaped_len = spec
                    .get(pos.saturating_add(1)..)
                    .and_then(|rest| rest.chars().next())
                    .map_or(0, char::len_utf8);
                pos = pos.saturating_add(1).saturating_add(escaped_len);
            } else {
                if byte == active {
                    quote = None;
                }
                pos = pos.saturating_add(1);
            }
            continue;
        }
        match byte {
            b'"' | b'\'' => {
                quote = Some(byte);
                pos = pos.saturating_add(1);
            }
            b'[' => {
                bracket_depth = bracket_depth.saturating_add(1);
                pos = pos.saturating_add(1);
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                pos = pos.saturating_add(1);
            }
            b'#' if file_mode && bracket_depth == 0 => {
                if let Some(segment) = spec.get(start..pos) {
                    push_segment(&mut segments, segment);
                }
                while bytes.get(pos).is_some_and(|&b| b != b'\n') {
                    pos = pos.saturating_add(1);
                }
                start = pos;
            }
            b',' if bracket_depth == 0 => {
                if let Some(segment) = spec.get(start..pos) {
                    push_segment(&mut segments, segment);
                }
                pos = pos.saturating_add(1);
                start = pos;
            }
            b'\r' if file_mode && bracket_depth == 0 => {
                pos = pos.saturating_add(1);
            }
            b'\n' if file_mode && bracket_depth == 0 => {
                if let Some(segment) = spec.get(start..pos) {
                    push_segment(&mut segments, segment);
                }
                pos = pos.saturating_add(1);
                start = pos;
            }
            _ => pos = pos.saturating_add(1),
        }
    }
    if let Some(segment) = spec.get(start..) {
        push_segment(&mut segments, segment);
    }
    segments
}
