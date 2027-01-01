//! Regression corpus: real-world-shaped spec files under
//! `tests/corpus/` (see its README for provenance and
//! licence). Every fixture must parse with exact structural
//! invariants, and the classification totals across the
//! corpus are pinned, so a grammar change that silently
//! reclassifies real-world shapes fails here instead of in
//! a consumer.

use std::collections::BTreeMap;
use std::path::PathBuf;

use opensuse_spec_model::document::{LineKind, parse_document};
use opensuse_spec_model::spec::parse_spec;

fn corpus_files() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("corpus dir readable")
        .map(|entry| entry.expect("corpus entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "spec"))
        .collect();
    files.sort();
    files
}

#[test]
fn corpus_parses_with_exact_invariants() {
    let files = corpus_files();
    assert_eq!(files.len(), 405, "corpus fixture count");

    let mut totals: BTreeMap<&str, usize> = BTreeMap::new();
    for path in &files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("{name}: fixture is not UTF-8 text: {e}"));
        let doc = parse_document(&text);
        assert_eq!(doc.text, text, "{name}: document text round-trips");

        let mut prev_end = 0;
        for (index, line) in doc.lines.iter().enumerate() {
            assert_eq!(line.number, index + 1, "{name}: line numbers sequential");
            assert!(
                line.span.start >= prev_end
                    && line.span.end <= text.len()
                    && text[prev_end..line.span.start]
                        .chars()
                        .all(|c| c == '\n' || c == '\r'),
                "{name}:{}: spans partition the text modulo terminators",
                line.number
            );
            assert!(
                line.span.start >= prev_end && line.span.end <= text.len(),
                "{name}:{}: span {:?} ordered and in bounds",
                line.number,
                line.span
            );
            assert_eq!(
                &text[line.span.clone()],
                line.text,
                "{name}:{}: span slices to line text",
                line.number
            );
            assert!(
                line.context_exact,
                "{name}:{}: context exact over the corpus",
                line.number
            );
            if let Some(block) = line.comment_block {
                assert!(
                    block < doc.comment_blocks.len(),
                    "{name}:{}: comment block index in bounds",
                    line.number
                );
            }
            let kind = match &line.kind {
                LineKind::Blank => "blank",
                LineKind::Comment(_) => "comment",
                LineKind::Tag(tag) => {
                    assert_eq!(
                        &text[tag.name_span.clone()],
                        tag.name,
                        "{name}:{}: tag name span",
                        line.number
                    );
                    assert_eq!(
                        &text[tag.value_span.clone()],
                        tag.value,
                        "{name}:{}: tag value span",
                        line.number
                    );
                    "tag"
                }
                LineKind::Section(section) => {
                    assert_eq!(
                        &text[section.token_span.clone()],
                        section.token,
                        "{name}:{}: section token span",
                        line.number
                    );
                    "section"
                }
                LineKind::Conditional(conditional) => {
                    assert_eq!(
                        &text[conditional.token_span.clone()],
                        conditional.token,
                        "{name}:{}: conditional token span",
                        line.number
                    );
                    "conditional"
                }
                LineKind::ParserDirective(parser) => {
                    assert_eq!(
                        &text[parser.token_span.clone()],
                        parser.token,
                        "{name}:{}: parser token span",
                        line.number
                    );
                    "parser"
                }
                LineKind::Directive(directive) => {
                    assert_eq!(
                        &text[directive.token_span.clone()],
                        directive.token,
                        "{name}:{}: directive token span",
                        line.number
                    );
                    "directive"
                }
                LineKind::Body => "body",
                LineKind::Continuation(_) => "continuation",
                _ => panic!("{name}:{}: unhandled line kind", line.number),
            };
            *totals.entry(kind).or_insert(0) += 1;
            prev_end = line.span.end;
        }

        *totals.entry("macro_span").or_insert(0) += doc.macro_spans.len();
        *totals.entry("comment_block").or_insert(0) += doc.comment_blocks.len();
        *totals.entry("unclosed_conditional").or_insert(0) += doc.unclosed_conditionals.len();
        for span in &doc.macro_spans {
            assert!(
                span.span.end <= text.len() && span.exact,
                "{name}: macro span {:?} in bounds and exact",
                span.span
            );
            assert_eq!(
                span.text(&text),
                &text[span.span.clone()],
                "{name}: macro span text"
            );
        }
        for block in &doc.comment_blocks {
            assert!(
                block.first_line >= 1
                    && block.first_line <= block.last_line
                    && block.last_line <= doc.lines.len()
                    && block.span.end <= text.len(),
                "{name}: comment block {block:?} in bounds"
            );
        }

        // The preamble reading and the document model agree
        // on the package name where both see one.
        let info = parse_spec(&text);
        let doc_name = doc
            .tags()
            .find(|(line, tag)| line.in_preamble() && tag.name_is("name"))
            .map(|(_, tag)| tag.value.trim().to_owned());
        if let (Some(info_name), Some(doc_name)) = (&info.name, &doc_name) {
            assert_eq!(info_name, doc_name, "{name}: Name agrees across readings");
            *totals.entry("name_agree").or_insert(0) += 1;
        }
    }

    // Classification snapshot over the whole corpus. A
    // deliberate grammar change updates these numbers in
    // the same commit, with the reclassified shapes named.
    // Macro-defined conditional openers: the corpus's two
    // `%ifpython2` lines classify conditional, not
    // directive.
    let expected: BTreeMap<&str, usize> = [
        ("blank", 1187),
        ("body", 1874),
        ("comment", 877),
        ("conditional", 496),
        ("continuation", 114),
        ("directive", 444),
        ("parser", 357),
        ("section", 1111),
        ("tag", 2304),
        ("unclosed_conditional", 1),
        ("name_agree", 252),
        ("comment_block", 290),
        ("macro_span", 2357),
    ]
    .into_iter()
    .collect();
    assert_eq!(totals, expected, "corpus classification totals");
}
