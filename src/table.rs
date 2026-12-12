//! One text table renderer for every CLI group, plus the
//! coordinate header joiner. Tables are space-aligned with a header
//! row, no borders, no truncation: the column gap is one space, a
//! row with the wrong cell count is an internal error (the tables
//! are built from library shapes, so a mismatch is a caller bug,
//! and the CLI reports it instead of panicking), and every cell is
//! stripped of terminal controls with newlines and tabs flattened
//! before measuring or printing, so server text cannot move the
//! cursor or break the row layout. JSON output is unaffected — it
//! escapes structurally.

use crate::debug::flatten_one_line;
use crate::error::{ErrorKind, GeectlError};

/// Render rows as a space-aligned table with a header row. Widths are
/// the widest value in the printed set, in characters. No trailing
/// spaces: the last column is never padded.
pub(crate) fn render_table(headers: &[&str], rows: &[Vec<String>]) -> Result<String, GeectlError> {
    // Server text reaches the terminal through these tables, and
    // `xml_unescape` decodes numeric references such as `&#27;`
    // into real control characters: strip them from every cell
    // with the shared terminal-safety helper before measuring or
    // printing, so a crafted name cannot move the cursor or inject
    // terminal sequences, and flatten newlines and tabs to spaces
    // so one cell cannot break the row layout.
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|cell| flatten_one_line(cell)).collect())
        .collect();
    let mut widths: Vec<usize> = headers
        .iter()
        .map(|header| header.chars().count())
        .collect();
    for row in &rows {
        if row.len() != headers.len() {
            return Err(GeectlError::new(
                ErrorKind::InternalError,
                format!(
                    "table row has {} cells, headers have {}",
                    row.len(),
                    headers.len()
                ),
            ));
        }
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }
    let mut lines = vec![join_row(headers, &widths)];
    for row in &rows {
        let cells: Vec<&str> = row.iter().map(String::as_str).collect();
        lines.push(join_row(&cells, &widths));
    }
    Ok(lines.join("\n"))
}

/// The const-generic array form as a thin adapter over the slice
/// form: the row length is type-enforced by the arrays, and the
/// shared renderer still owns the gap, the sanitization, and the
/// failure mode.
pub(crate) fn render_table_array<const N: usize>(
    headers: [&str; N],
    rows: &[[String; N]],
) -> Result<String, GeectlError> {
    let rows: Vec<Vec<String>> = rows.iter().map(|row| row.to_vec()).collect();
    render_table(&headers, &rows)
}

fn join_row(cells: &[&str], widths: &[usize]) -> String {
    cells
        .iter()
        .enumerate()
        .map(|(index, cell)| format!("{:<width$}", cell, width = widths[index]))
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end()
        .to_string()
}

/// Join a coordinate header line and its body text: the header on
/// its own line, then the text.
pub(crate) fn with_header(header: &str, text: String) -> String {
    format!("{header}\n{text}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_table_aligns_columns_with_one_space_and_no_trailing_spaces() {
        let text = render_table(
            &["PACKAGE", "REVISION"],
            &[
                vec!["foo".to_string(), "1".to_string()],
                vec!["longer-name".to_string(), "-".to_string()],
            ],
        )
        .expect("table renders");
        assert_eq!(text, "PACKAGE     REVISION\nfoo         1\nlonger-name -");
        for line in text.lines() {
            assert_eq!(line, line.trim_end());
        }
    }

    #[test]
    fn render_table_measures_widths_in_characters() {
        // Widths are characters, not bytes: a two-byte `é` is one
        // column wide, so the second column still aligns.
        let text = render_table(
            &["ID", "STATE"],
            &[
                vec!["é".to_string(), "x".to_string()],
                vec!["yy".to_string(), "z".to_string()],
            ],
        )
        .expect("table renders");
        assert_eq!(text, "ID STATE\né  x\nyy z");
    }

    #[test]
    fn render_table_reports_a_bad_row_instead_of_panicking() {
        let err = render_table(&["NAME"], &[vec!["a".to_string(), "b".to_string()]]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InternalError);
        assert!(
            err.to_string()
                .contains("table row has 2 cells, headers have 1"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn render_table_strips_terminal_controls_from_cells() {
        let text =
            render_table(&["NAME"], &[vec!["a\x1b[31mred".to_string()]]).expect("table renders");
        assert!(
            !text.contains('\x1b'),
            "a cell must not carry an escape: {text:?}"
        );
        assert!(
            text.contains("a"),
            "the cell text itself survives the strip: {text:?}"
        );
    }

    #[test]
    fn render_table_flattens_newlines_and_tabs_in_cells() {
        let text = render_table(&["NAME"], &[vec!["a\nb\tc".to_string()]]).expect("table renders");
        assert_eq!(text, "NAME\na b c");
    }

    #[test]
    fn render_table_flattens_unicode_line_and_paragraph_separators_in_cells() {
        let text = render_table(&["NAME"], &[vec!["a\u{2028}b\u{2029}c".to_string()]])
            .expect("table renders");
        assert_eq!(text, "NAME\na b c");
    }

    #[test]
    fn render_table_array_matches_the_slice_form() {
        let text = render_table_array(
            ["PACKAGE", "REVISION"],
            &[
                ["foo".to_string(), "1".to_string()],
                ["longer-name".to_string(), "-".to_string()],
            ],
        )
        .expect("table renders");
        assert_eq!(text, "PACKAGE     REVISION\nfoo         1\nlonger-name -");
    }

    #[test]
    fn with_header_joins_the_header_and_the_text() {
        assert_eq!(
            with_header("project: p", "no results".to_string()),
            "project: p\nno results"
        );
    }
}
