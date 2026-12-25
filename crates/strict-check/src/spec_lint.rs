use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::output::Finding;

const VAGUE_TERMS: &[&str] = &[
    "appropriate",
    "appropriately",
    "properly",
    "correctly",
    "gracefully",
    "as expected",
    "should work",
    "works well",
    "fast",
    "quickly",
    "slow",
    "reasonable",
    "reasonably",
    "user-friendly",
    "cleanly",
    "etc.",
    "and so on",
    "tbd",
    "todo",
    "fixme",
];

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
        }
    }
}

struct SpecParseState {
    seen_ids: BTreeSet<String>,
    ordered_ids: Vec<String>,
    current_block: Option<ScenarioBlock>,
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

#[must_use]
pub fn lint_spec_file(root: &Path) -> SpecLintResult {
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

    lint_spec_content(&content)
}

#[must_use]
pub fn lint_spec_content(content: &str) -> SpecLintResult {
    let mut state = SpecParseState {
        seen_ids: BTreeSet::new(),
        ordered_ids: Vec::new(),
        current_block: None,
        findings: Vec::new(),
    };
    let mut fence = FenceState::default();

    for (line_idx, raw_line) in content.lines().enumerate() {
        if fence.advance(raw_line) {
            continue;
        }
        let line_num = u32::try_from(line_idx.saturating_add(1)).unwrap_or(u32::MAX);
        if raw_line.starts_with("## ") || raw_line.trim_end() == "##" {
            handle_h2_heading(raw_line, line_num, &mut state);
            continue;
        }
        if let Some(block) = state.current_block.as_mut() {
            inspect_scenario_line(block, raw_line, line_num, &mut state.findings);
        }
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

    SpecLintResult {
        scenario_ids: state.ordered_ids,
        findings: state.findings,
    }
}

fn handle_h2_heading(raw_line: &str, line_num: u32, state: &mut SpecParseState) {
    if let Some(prev) = state.current_block.take() {
        finalize_scenario_block(&prev, &mut state.findings);
    }

    let Some(id) = parse_scenario_heading(raw_line) else {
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

    if !state.seen_ids.insert(id.clone()) {
        state.findings.push(
            Finding::error(
                "SR-SPEC-FORMAT",
                format!("duplicate scenario heading `{id}` in spec/behaviour.md"),
                "use a unique `SR-NNN` identifier for each scenario heading",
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

fn parse_scenario_heading(raw_line: &str) -> Option<String> {
    let rest = raw_line.strip_prefix("## ")?;
    let after_sr = rest.strip_prefix("SR-")?;
    let (digits, after_colon) = after_sr.split_once(':')?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let starts_with_ws = after_colon
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_whitespace());
    if !starts_with_ws || after_colon.trim().is_empty() {
        return None;
    }
    Some(format!("SR-{digits}"))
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
    check_vague_terms(raw_line, line_num, findings);
    let clause_line = strip_list_marker(trimmed);
    match match_gwt_keyword(clause_line) {
        KeywordMatch::Valid(keyword) => apply_gwt_transition(block, keyword, line_num, findings),
        KeywordMatch::EmptyClause(label) => {
            findings.push(
                Finding::error(
                    "SR-SPEC-GWT",
                    format!("scenario `{}` has empty `{label}` clause", block.id),
                    "provide a non-empty precondition, action, or postcondition after the keyword",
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
        return if tail.trim().is_empty() {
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

fn check_vague_terms(raw_line: &str, line_num: u32, findings: &mut Vec<Finding>) {
    let norm = raw_line
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    for term in VAGUE_TERMS {
        if contains_whole_term(&norm, term) {
            findings.push(
                Finding::error(
                    "SR-SPEC-VAGUE",
                    format!("ambiguous/untestable term `{term}` in scenario"),
                    "replace vague wording with concrete, measurable inputs and postconditions",
                )
                .with_file("spec/behaviour.md")
                .with_span(Some(line_num), None),
            );
        }
    }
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
