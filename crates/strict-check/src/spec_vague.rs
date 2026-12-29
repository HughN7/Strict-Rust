use std::fs;
use std::path::Path;

use walkdir::WalkDir;

use crate::config::normalize_rel_path;
use crate::output::Finding;
use crate::spec_md::{FenceState, HtmlCommentState};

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
        let is_md = entry
            .path()
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));
        let is_root_behaviour = if cfg!(any(windows, target_os = "macos")) {
            entry
                .path()
                .strip_prefix(&spec_dir)
                .ok()
                .and_then(|rel| rel.to_str())
                .is_some_and(|rel| rel.eq_ignore_ascii_case("behaviour.md"))
        } else {
            entry.path() == spec_dir.join("behaviour.md")
        };
        if !entry.file_type().is_file() || !is_md || is_root_behaviour {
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
        if fence.is_open() {
            let _ = fence.advance(raw_line);
            continue;
        }
        if !comments.is_open() && fence.advance(raw_line) {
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
    let cleaned = strip_inline_html_tags(joined);
    let norm = normalize_prose_for_vague_check(&cleaned);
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
    let cleaned = strip_inline_html_tags(raw_line);
    let norm = normalize_prose_for_vague_check(&cleaned);
    for term in VAGUE_TERMS {
        if term.contains(' ') {
            continue;
        }
        if contains_whole_term(&norm, term) {
            push_vague_finding(rel_file, term, line_num, findings);
        }
    }
}

fn normalize_prose_for_vague_check(no_html: &str) -> String {
    let mut unescaped = String::with_capacity(no_html.len());
    let mut chars = no_html.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(&next) = chars.peek()
            && next.is_ascii_punctuation()
        {
            unescaped.push(next);
            let _ = chars.next();
            continue;
        }
        if !matches!(
            ch,
            '*' | '_' | '~' | '`' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}'
        ) {
            unescaped.push(ch);
        }
    }
    unescaped
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn strip_inline_html_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(lt) = rest.find('<') {
        out.push_str(rest.get(..lt).unwrap_or(""));
        let after_lt = rest.get(lt.saturating_add(1)..).unwrap_or("");
        let starts_tag = after_lt
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '/');
        if starts_tag && let Some(gt) = after_lt.find('>') {
            rest = after_lt.get(gt.saturating_add(1)..).unwrap_or("");
            continue;
        }
        out.push('<');
        rest = after_lt;
    }
    out.push_str(rest);
    out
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn extra_spec_markdown_skips_behaviour_and_non_md_and_handles_fences_and_comments() {
        let tmp = TempDir::new().unwrap();
        let spec = tmp.path().join("spec");
        let sub = spec.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(spec.join("behaviour.md"), "This is fast.\n").unwrap();
        fs::write(spec.join("notes.txt"), "This is fast.\n").unwrap();
        fs::write(
            sub.join("extra.md"),
            "```\nfast inside fence\n```\n<!--\n```\n-->\nThis is fast.\nworks\nwell\n",
        )
        .unwrap();

        let mut findings = Vec::new();
        lint_extra_spec_markdown(tmp.path(), &mut findings);

        assert_eq!(findings.len(), 2, "unexpected findings: {findings:?}");
        assert!(findings.iter().any(|item| {
            item.rule == "SR-SPEC-VAGUE"
                && item.message.contains("`fast`")
                && item.line == Some(7)
        }));
        assert!(findings.iter().any(|item| {
            item.rule == "SR-SPEC-VAGUE" && item.message.contains("`works well`")
        }));
    }

    #[test]
    fn extra_spec_markdown_reports_unclosed_fence_and_unclosed_comment() {
        for content in ["```\nunclosed\n", "<!--\nunclosed\n"] {
            let tmp = TempDir::new().unwrap();
            let spec = tmp.path().join("spec");
            fs::create_dir_all(&spec).unwrap();
            fs::write(spec.join("extra.md"), content).unwrap();

            let mut findings = Vec::new();
            lint_extra_spec_markdown(tmp.path(), &mut findings);

            assert!(
                findings
                    .iter()
                    .any(|item| item.rule == "SR-SPEC-FORMAT" && item.message.contains("unclosed")),
                "expected SR-SPEC-FORMAT for `{content:?}`, got {findings:?}"
            );
        }
    }

    #[test]
    fn vague_check_handles_escapes_html_tags_and_word_boundaries() {
        let mut hits = Vec::new();
        check_vague_terms(r"\fast", 1, &mut hits);
        assert_eq!(hits.len(), 1);

        hits.clear();
        check_vague_terms("<b>fast</b>", 1, &mut hits);
        assert_eq!(hits.len(), 1);

        hits.clear();
        check_vague_terms("f</b>a<b>s</b>t", 1, &mut hits);
        assert_eq!(hits.len(), 1);

        hits.clear();
        check_vague_terms("steadfast", 1, &mut hits);
        assert!(hits.is_empty());

        hits.clear();
        check_vague_terms("fast.", 1, &mut hits);
        assert_eq!(hits.len(), 1);

        hits.clear();
        check_vague_terms_joined("as   expected", 1, &mut hits);
        assert_eq!(hits.len(), 1);
    }
}
