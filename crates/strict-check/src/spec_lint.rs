use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::StrictCheckError;
use crate::lock::ensure_no_symlink_components;
use crate::output::Finding;
use crate::spec_vague::{check_vague_terms, check_vague_terms_joined, lint_extra_spec_markdown};

#[derive(Debug, Clone)]
pub struct SpecLintResult {
    pub scenario_ids: Vec<String>,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GwtState {
    Init,
    Given,
    When,
    Then,
}

#[derive(Clone, Copy)]
enum GwtKeyword {
    Given,
    When,
    Then,
    And,
}

enum KeywordMatch {
    Valid(GwtKeyword),
    EmptyClause(&'static str),
    NotKeyword,
}

struct ScenarioBlock {
    id: String,
    heading_line: u32,
    state: GwtState,
    has_given: bool,
    has_when: bool,
    has_then: bool,
    prose_lines: Vec<String>,
}

impl ScenarioBlock {
    fn new(id: String, heading_line: u32) -> Self {
        Self {
            id,
            heading_line,
            state: GwtState::Init,
            has_given: false,
            has_when: false,
            has_then: false,
            prose_lines: Vec::new(),
        }
    }
}

struct SpecParseState {
    seen_ids: BTreeSet<String>,
    seen_numeric: BTreeSet<u128>,
    ordered_ids: Vec<String>,
    current_block: Option<ScenarioBlock>,
    preamble_lines: Vec<String>,
    findings: Vec<Finding>,
}

#[derive(Default)]
pub(crate) struct FenceState {
    active: Option<(char, usize)>,
}

impl FenceState {
    pub(crate) fn advance(&mut self, raw_line: &str) -> bool {
        let stripped = strip_up_to_three_spaces(raw_line);
        if let Some((open_char, open_len)) = self.active {
            if let Some((run_char, run_len, rest)) = parse_fence_run(stripped)
                && run_char == open_char
                && run_len >= open_len
                && rest.trim().is_empty()
            {
                self.active = None;
            }
            return true;
        }
        if let Some((fence_char, fence_len, rest)) = parse_fence_run(stripped)
            && (fence_char != '`' || !rest.contains('`'))
        {
            self.active = Some((fence_char, fence_len));
            return true;
        }
        false
    }

    pub(crate) fn is_open(&self) -> bool {
        self.active.is_some()
    }
}

#[derive(Default)]
pub(crate) struct HtmlCommentState {
    in_comment: bool,
}

impl HtmlCommentState {
    pub(crate) fn strip_line(&mut self, line: &str) -> String {
        let mut out = String::new();
        let mut rest = line;
        while !rest.is_empty() {
            if self.in_comment {
                let Some(end_idx) = rest.find("-->") else {
                    return out;
                };
                self.in_comment = false;
                rest = rest.get(end_idx.saturating_add(3)..).unwrap_or("");
                continue;
            }
            let Some(start_idx) = rest.find("<!--") else {
                out.push_str(rest);
                return out;
            };
            out.push_str(rest.get(..start_idx).unwrap_or(""));
            self.in_comment = true;
            rest = rest.get(start_idx.saturating_add(4)..).unwrap_or("");
        }
        out
    }

    pub(crate) fn is_open(&self) -> bool {
        self.in_comment
    }
}

#[must_use]
pub fn lint_spec_file(root: &Path) -> SpecLintResult {
    if let Err(err) = ensure_no_symlink_components(root, "spec/behaviour.md") {
        let finding = Finding::error(
            "SR-SPEC-FORMAT",
            format!("invalid spec/behaviour.md path: {err}"),
            "replace symlinked spec directories or files with regular files",
        )
        .with_file("spec/behaviour.md");
        return SpecLintResult {
            scenario_ids: Vec::new(),
            findings: vec![finding],
        };
    }
    let spec_path = root.join("spec").join("behaviour.md");
    let content = match fs::read_to_string(&spec_path) {
        Ok(text) => text,
        Err(err) => {
            let finding = Finding::error(
                "SR-SPEC-FORMAT",
                format!("could not read spec/behaviour.md: {err}"),
                "create valid UTF-8 `spec/behaviour.md` with `## SR-001: <title>` scenario blocks",
            )
            .with_file("spec/behaviour.md");
            return SpecLintResult {
                scenario_ids: Vec::new(),
                findings: vec![finding],
            };
        }
    };

    let mut result = lint_spec_content(&content);
    lint_extra_spec_markdown(root, &mut result.findings);
    result
}

pub(crate) fn parse_canonical_scenarios(root: &Path) -> Result<Vec<String>, StrictCheckError> {
    ensure_no_symlink_components(root, "spec/behaviour.md")?;
    let path = root.join("spec").join("behaviour.md");
    let content = fs::read_to_string(&path).map_err(|err| {
        StrictCheckError::Config(format!("failed to read spec/behaviour.md: {err}"))
    })?;
    let parsed = lint_spec_content(&content);
    if let Some(format_err) = parsed
        .findings
        .iter()
        .find(|finding| finding.rule == "SR-SPEC-FORMAT")
    {
        return Err(StrictCheckError::Config(format_err.message.clone()));
    }
    Ok(parsed.scenario_ids)
}

#[must_use]
pub fn lint_spec_content(content: &str) -> SpecLintResult {
    let mut state = SpecParseState {
        seen_ids: BTreeSet::new(),
        seen_numeric: BTreeSet::new(),
        ordered_ids: Vec::new(),
        current_block: None,
        preamble_lines: Vec::new(),
        findings: Vec::new(),
    };
    let mut fence = FenceState::default();
    let mut comments = HtmlCommentState::default();

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line_num = u32::try_from(line_idx.saturating_add(1)).unwrap_or(u32::MAX);
        if fence.advance(raw_line) {
            continue;
        }
        let clean_line = comments.strip_line(raw_line);
        let trimmed_start = strip_up_to_three_spaces(&clean_line).trim_start_matches('\t');
        if trimmed_start.starts_with("## ") || trimmed_start.trim_end() == "##" {
            handle_h2_heading(trimmed_start, line_num, &mut state);
            continue;
        }
        if let Some(block) = state.current_block.as_mut() {
            inspect_scenario_line(block, trimmed_start, line_num, &mut state.findings);
        } else if !trimmed_start.trim().is_empty() {
            state.preamble_lines.push(trimmed_start.trim().to_owned());
        }
    }

    finalize_spec_parse(fence.is_open(), comments.is_open(), &mut state);
    SpecLintResult {
        scenario_ids: state.ordered_ids,
        findings: state.findings,
    }
}

fn finalize_spec_parse(fence_open: bool, comment_open: bool, state: &mut SpecParseState) {
    if fence_open {
        state.findings.push(
            Finding::error(
                "SR-SPEC-FORMAT",
                "unclosed fenced code block in spec/behaviour.md",
                "close every ``` or ~~~ code fence before EOF",
            )
            .with_file("spec/behaviour.md"),
        );
    }
    if comment_open {
        state.findings.push(
            Finding::error(
                "SR-SPEC-FORMAT",
                "unclosed HTML comment (`<!--`) in spec/behaviour.md",
                "close every HTML comment with `-->` before EOF",
            )
            .with_file("spec/behaviour.md"),
        );
    }
    if !state.preamble_lines.is_empty() {
        let joined = state.preamble_lines.join(" ");
        check_vague_terms(&joined, 1, &mut state.findings);
    }
    if let Some(last) = state.current_block.take() {
        finalize_scenario_block(&last, &mut state.findings);
    }
    if state.ordered_ids.is_empty() {
        state.findings.push(
            Finding::error(
                "SR-SPEC-FORMAT",
                "spec/behaviour.md contains zero `## SR-NNN: <title>` scenario headings",
                "add at least one scenario heading formatted as `## SR-001: <title>`",
            )
            .with_file("spec/behaviour.md"),
        );
    }
}

fn handle_h2_heading(raw_line: &str, line_num: u32, state: &mut SpecParseState) {
    if let Some(prev) = state.current_block.take() {
        finalize_scenario_block(&prev, &mut state.findings);
    }

    let Some((id, num)) = parse_scenario_heading(raw_line) else {
        state.findings.push(
            Finding::error(
                "SR-SPEC-FORMAT",
                format!("invalid H2 heading `{}` (expected `## SR-NNN: <title>`)", raw_line.trim()),
                "format every H2 heading as `## SR-NNN: <non-empty title>`",
            )
            .with_file("spec/behaviour.md")
            .with_span(Some(line_num), None),
        );
        return;
    };

    if !state.seen_ids.insert(id.clone()) || !state.seen_numeric.insert(num) {
        state.findings.push(
            Finding::error(
                "SR-SPEC-FORMAT",
                format!("duplicate or colliding scenario heading `{id}` in spec/behaviour.md"),
                "use a unique numeric `SR-NNN` identifier for each scenario heading",
            )
            .with_file("spec/behaviour.md")
            .with_span(Some(line_num), None),
        );
    } else {
        state.ordered_ids.push(id.clone());
    }

    check_vague_terms(raw_line, line_num, &mut state.findings);
    state.current_block = Some(ScenarioBlock::new(id, line_num));
}

fn parse_scenario_heading(raw_line: &str) -> Option<(String, u128)> {
    let rest = raw_line.strip_prefix("## ")?;
    let after_sr = rest.strip_prefix("SR-")?;
    let (digits, after_colon) = after_sr.split_once(':')?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let numeric = digits.parse::<u128>().ok()?;
    let starts_with_ws = after_colon
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_whitespace());
    if !starts_with_ws || after_colon.trim().is_empty() {
        return None;
    }
    Some((format!("SR-{digits}"), numeric))
}

fn inspect_scenario_line(
    block: &mut ScenarioBlock,
    raw_line: &str,
    line_num: u32,
    findings: &mut Vec<Finding>,
) {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return;
    }
    block.prose_lines.push(trimmed.to_owned());
    check_vague_terms(raw_line, line_num, findings);
    let clause_line = strip_list_marker(trimmed);
    match match_gwt_keyword(clause_line) {
        KeywordMatch::Valid(keyword) => apply_gwt_transition(block, keyword, line_num, findings),
        KeywordMatch::EmptyClause(label) => {
            findings.push(
                Finding::error(
                    "SR-SPEC-GWT",
                    format!("scenario `{}` has empty or trivial `{label}` clause", block.id),
                    "provide a concrete precondition, action, or postcondition with alphanumeric text",
                )
                .with_file("spec/behaviour.md")
                .with_span(Some(line_num), None),
            );
        }
        KeywordMatch::NotKeyword => {}
    }
}

fn strip_list_marker(trimmed: &str) -> &str {
    if let Some(rest) = trimmed
        .strip_prefix('-')
        .or_else(|| trimmed.strip_prefix('*'))
        && rest
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_whitespace())
    {
        return rest.trim_start();
    }
    trimmed
}

fn match_gwt_keyword(line: &str) -> KeywordMatch {
    const KEYWORDS: &[(&str, &str, GwtKeyword)] = &[
        ("given", "Given", GwtKeyword::Given),
        ("when", "When", GwtKeyword::When),
        ("then", "Then", GwtKeyword::Then),
        ("and", "And", GwtKeyword::And),
    ];

    for (lower_kw, title_kw, variant) in KEYWORDS {
        let Some(prefix) = line.get(..lower_kw.len()) else {
            continue;
        };
        if !prefix.eq_ignore_ascii_case(lower_kw) {
            continue;
        }
        let tail = line.get(lower_kw.len()..).unwrap_or("");
        if tail.is_empty() {
            return KeywordMatch::EmptyClause(title_kw);
        }
        if !tail.chars().next().is_some_and(|ch| ch.is_ascii_whitespace()) {
            continue;
        }
        let alnum_count = tail.chars().filter(|ch| ch.is_alphanumeric()).count();
        return if alnum_count < 2 {
            KeywordMatch::EmptyClause(title_kw)
        } else {
            KeywordMatch::Valid(*variant)
        };
    }
    KeywordMatch::NotKeyword
}

fn apply_gwt_transition(
    block: &mut ScenarioBlock,
    keyword: GwtKeyword,
    line_num: u32,
    findings: &mut Vec<Finding>,
) {
    match (block.state, keyword) {
        (GwtState::Init, GwtKeyword::Given) => {
            block.state = GwtState::Given;
            block.has_given = true;
        }
        (GwtState::Init, GwtKeyword::When) => {
            push_gwt_error(block, line_num, "`When` appears before `Given`", findings);
            block.state = GwtState::When;
            block.has_when = true;
        }
        (GwtState::Init, GwtKeyword::Then) => {
            push_gwt_error(block, line_num, "`Then` appears before `Given` and `When`", findings);
            block.state = GwtState::Then;
            block.has_then = true;
        }
        (GwtState::Init, GwtKeyword::And) => {
            push_gwt_error(block, line_num, "`And` cannot appear before `Given`", findings);
        }
        (GwtState::Given, GwtKeyword::Given) => {
            push_gwt_error(block, line_num, "duplicate `Given` clause; use `And`", findings);
        }
        (GwtState::Given, GwtKeyword::When) => {
            block.state = GwtState::When;
            block.has_when = true;
        }
        (GwtState::Given, GwtKeyword::Then) => {
            push_gwt_error(block, line_num, "`Then` appears before `When`", findings);
            block.state = GwtState::Then;
            block.has_then = true;
        }
        (GwtState::When, GwtKeyword::Given) => {
            push_gwt_error(block, line_num, "`Given` cannot appear after `When`", findings);
        }
        (GwtState::When, GwtKeyword::When) => {
            push_gwt_error(block, line_num, "duplicate `When` clause; use `And`", findings);
        }
        (GwtState::When, GwtKeyword::Then) => {
            block.state = GwtState::Then;
            block.has_then = true;
        }
        (GwtState::Then, GwtKeyword::Given) => {
            push_gwt_error(block, line_num, "`Given` cannot appear after `Then`", findings);
        }
        (GwtState::Then, GwtKeyword::When) => {
            push_gwt_error(block, line_num, "`When` cannot appear after `Then`", findings);
        }
        (GwtState::Then, GwtKeyword::Then) => {
            push_gwt_error(block, line_num, "duplicate `Then` clause; use `And`", findings);
        }
        (GwtState::Given | GwtState::When | GwtState::Then, GwtKeyword::And) => {}
    }
}

fn push_gwt_error(
    block: &ScenarioBlock,
    line_num: u32,
    detail: &str,
    findings: &mut Vec<Finding>,
) {
    findings.push(
        Finding::error(
            "SR-SPEC-GWT",
            format!("scenario `{}`: {detail}", block.id),
            "order each scenario strictly as Given -> When -> Then (with optional `And` continuations)",
        )
        .with_file("spec/behaviour.md")
        .with_span(Some(line_num), None),
    );
}

fn finalize_scenario_block(block: &ScenarioBlock, findings: &mut Vec<Finding>) {
    if !block.prose_lines.is_empty() {
        let joined = block.prose_lines.join(" ");
        check_vague_terms_joined(&joined, block.heading_line, findings);
    }
    let mut missing = Vec::new();
    if !block.has_given {
        missing.push("Given");
    }
    if !block.has_when {
        missing.push("When");
    }
    if !block.has_then {
        missing.push("Then");
    }
    if !missing.is_empty() {
        findings.push(
            Finding::error(
                "SR-SPEC-GWT",
                format!(
                    "scenario `{}` is missing required clause(s): {}",
                    block.id,
                    missing.join(", ")
                ),
                "include non-empty `Given`, `When`, and `Then` clauses in every scenario",
            )
            .with_file("spec/behaviour.md")
            .with_span(Some(block.heading_line), None),
        );
    }
}

fn strip_up_to_three_spaces(raw_line: &str) -> &str {
    let mut spaces: usize = 0;
    let mut byte_offset: usize = 0;
    for ch in raw_line.chars() {
        if ch == ' ' && spaces < 3 {
            spaces = spaces.saturating_add(1);
            byte_offset = byte_offset.saturating_add(1);
        } else {
            break;
        }
    }
    raw_line.get(byte_offset..).unwrap_or(raw_line)
}

fn parse_fence_run(line: &str) -> Option<(char, usize, &str)> {
    let first = line.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let run_len = line.chars().take_while(|ch| *ch == first).count();
    if run_len < 3 {
        return None;
    }
    let rest = line.get(run_len..).unwrap_or("");
    Some((first, run_len, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_template_spec_passes_without_findings() {
        let spec = include_str!("../../../template/spec/behaviour.md");
        let res = lint_spec_content(spec);
        assert!(res.findings.is_empty(), "findings: {:?}", res.findings);
        assert_eq!(res.scenario_ids, vec!["SR-001", "SR-002", "SR-003"]);
    }

    #[test]
    fn givenchy_and_steadfast_do_not_false_positive() {
        let ok = "## SR-001: Steadfast parser\nGiven a steadfast input\nAnd Givenchy label text\nWhen parsed\nThen returns Ok\n";
        let res = lint_spec_content(ok);
        assert!(res.findings.is_empty(), "findings: {:?}", res.findings);
    }
}
