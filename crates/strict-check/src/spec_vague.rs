use std::fs;
use std::path::Path;

use walkdir::WalkDir;

use crate::config::normalize_rel_path;
use crate::output::Finding;
use crate::spec_lint::{FenceState, HtmlCommentState};

const VAGUE_TERMS: &[&str] = &[
    "appropriate",
    "appropriately",
    "proper",
    "properly",
    "correct",
    "correctly",
    "graceful",
    "gracefully",
    "as expected",
    "should work",
    "works well",
    "fast",
    "faster",
    "quick",
    "quickly",
    "slow",
    "slower",
    "reasonable",
    "reasonably",
    "user-friendly",
    "cleanly",
    "etc",
    "and so on",
    "tbd",
    "todo",
    "fixme",
];

pub(crate) fn lint_extra_spec_markdown(root: &Path, findings: &mut Vec<Finding>) {
    let spec_dir = root.join("spec");
    if !spec_dir.is_dir() {
        return;
    }
    for entry_res in WalkDir::new(&spec_dir).follow_links(false) {
        let Ok(entry) = entry_res else {
            findings.push(
                Finding::error(
                    "SR-SPEC-FORMAT",
                    "failed to traverse `spec/` directory",
                    "ensure `spec/` contains only readable regular files and directories",
                )
                .with_file("spec"),
            );
            continue;
        };
        if entry.file_type().is_symlink() {
            findings.push(
                Finding::error(
                    "SR-SPEC-FORMAT",
                    "symlink inside `spec/` is forbidden",
                    "replace symlinks in `spec/` with regular files",
                )
                .with_file("spec"),
            );
            continue;
        }
        if !entry.file_type().is_file()
            || entry.path().extension().and_then(|ext| ext.to_str()) != Some("md")
            || entry.path() == spec_dir.join("behaviour.md")
        {
            continue;
        }
        lint_extra_md_file(root, entry.path(), findings);
    }
}

fn lint_extra_md_file(root: &Path, path: &Path, findings: &mut Vec<Finding>) {
    let label = normalize_rel_path(root, path)
        .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));
    let Ok(text) = fs::read_to_string(path) else {
        findings.push(
            Finding::error(
                "SR-SPEC-FORMAT",
                format!("could not read extra spec file `{label}`"),
                "ensure all markdown files under `spec/` are valid UTF-8",
            )
            .with_file(label),
        );
        return;
    };
    let mut fence = FenceState::default();
    let mut comments = HtmlCommentState::default();
    let mut prose_lines = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        if fence.advance(raw_line) {
            continue;
        }
        let clean = comments.strip_line(raw_line);
        let line_num = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
        check_vague_terms_in_file(&clean, &label, line_num, findings);
        if !clean.trim().is_empty() {
            prose_lines.push(clean.trim().to_owned());
        }
    }
    if !prose_lines.is_empty() {
        check_vague_terms_joined_in_file(&prose_lines.join(" "), &label, 1, findings);
    }
    if fence.is_open() || comments.is_open() {
        findings.push(
            Finding::error(
                "SR-SPEC-FORMAT",
                format!("unclosed code fence or HTML comment in `{label}`"),
                "close all fenced code blocks and HTML comments in `spec/` markdown files",
            )
            .with_file(label),
        );
    }
}

pub(crate) fn check_vague_terms_joined(joined: &str, line_num: u32, findings: &mut Vec<Finding>) {
    check_vague_terms_joined_in_file(joined, "spec/behaviour.md", line_num, findings);
}

fn check_vague_terms_joined_in_file(
    joined: &str,
    rel_file: &str,
    line_num: u32,
    findings: &mut Vec<Finding>,
) {
    let norm = normalize_prose_for_vague_check(joined);
    for term in VAGUE_TERMS {
        if !term.contains(' ') {
            continue;
        }
        if contains_whole_term(&norm, term) {
            push_vague_finding(rel_file, term, line_num, findings);
        }
    }
}

pub(crate) fn check_vague_terms(raw_line: &str, line_num: u32, findings: &mut Vec<Finding>) {
    check_vague_terms_in_file(raw_line, "spec/behaviour.md", line_num, findings);
}

fn check_vague_terms_in_file(
    raw_line: &str,
    rel_file: &str,
    line_num: u32,
    findings: &mut Vec<Finding>,
) {
    let norm = normalize_prose_for_vague_check(raw_line);
    for term in VAGUE_TERMS {
        if contains_whole_term(&norm, term) {
            push_vague_finding(rel_file, term, line_num, findings);
        }
    }
}

fn normalize_prose_for_vague_check(raw: &str) -> String {
    let stripped: String = raw
        .chars()
        .filter(|ch| {
            !matches!(
                *ch,
                '*' | '_' | '~' | '`' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}'
            )
        })
        .collect();
    stripped
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn push_vague_finding(rel_file: &str, term: &str, line_num: u32, findings: &mut Vec<Finding>) {
    findings.push(
        Finding::error(
            "SR-SPEC-VAGUE",
            format!("ambiguous/untestable term `{term}` in scenario"),
            "replace vague wording with concrete, measurable inputs and postconditions",
        )
        .with_file(rel_file)
        .with_span(Some(line_num), None),
    );
}

fn contains_whole_term(norm: &str, term: &str) -> bool {
    let bytes = norm.as_bytes();
    let term_len = term.len();
    norm.match_indices(term).any(|(idx, _)| {
        let prefix_ok = match idx.checked_sub(1).and_then(|prev| bytes.get(prev)) {
            None => true,
            Some(byte) => !byte.is_ascii_alphanumeric(),
        };
        let suffix_ok = match idx.checked_add(term_len).and_then(|next| bytes.get(next)) {
            None => true,
            Some(byte) => !byte.is_ascii_alphanumeric(),
        };
        prefix_ok && suffix_ok
    })
}
