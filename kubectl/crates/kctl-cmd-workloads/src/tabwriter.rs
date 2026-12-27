//! Column alignment with the rules of Go's `text/tabwriter`, as `kubectl describe` sets it up.

/// Spaces between a column's widest cell and the next column.
const PADDING: usize = 2;

/// Aligns tab-separated `text`.
///
/// A cell ends with a tab, so the last cell of a line is never padded. A column spans the
/// neighbouring lines that have a tab-terminated cell at that position, and each such span gets
/// its own width.
pub(crate) fn align(text: &str) -> String {
    let lines: Vec<Vec<&str>> = text
        .split(['\n', '\u{c}'])
        .map(|line| line.split(['\t', '\u{b}']).collect())
        .collect();
    let mut out = String::with_capacity(text.len() + text.len() / 2);
    // Width of each open column. One closes at the first line without a cell in it.
    let mut widths: Vec<usize> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let Some((last, cells)) = line.split_last() else {
            continue;
        };
        widths.truncate(cells.len());
        for (column, cell) in cells.iter().enumerate() {
            let width = if let Some(&width) = widths.get(column) {
                width
            } else {
                let width = column_width(lines.get(index..).unwrap_or(&[]), column);
                widths.push(width);
                width
            };
            out.push_str(cell);
            for _ in cell.chars().count()..width {
                out.push(' ');
            }
        }
        out.push_str(last);
    }
    out
}

fn column_width(lines: &[Vec<&str>], column: usize) -> usize {
    lines
        .iter()
        .take_while(|line| line.len() > column + 1)
        .filter_map(|line| line.get(column))
        .map(|cell| cell.chars().count())
        .max()
        .unwrap_or(0)
        + PADDING
}

#[cfg(test)]
mod tests {
    use super::align;

    #[test]
    fn columns_span_neighbouring_lines_only() {
        assert_eq!(
            align("Name:\tpod\nLabels:\ta=b\n\tc=d\nContainers:\n  app:\n    Image:\tx\n"),
            "Name:    pod\nLabels:  a=b\n         c=d\nContainers:\n  app:\n    Image:  x\n"
        );
    }

    #[test]
    fn later_columns_align_within_the_lines_that_have_them() {
        assert_eq!(
            align("a:\tlong value\tOptional: true\nbb:\tx\nccc:\ty\tz\n"),
            "a:    long value  Optional: true\nbb:   x\nccc:  y  z\n"
        );
    }

    #[test]
    fn widths_count_characters_and_trailing_spaces_stay() {
        assert_eq!(align("é\tx\nab\ty \nq\t\n"), "é   x\nab  y \nq   \n");
    }
}
