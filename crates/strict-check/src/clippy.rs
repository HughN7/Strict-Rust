use std::path::Path;
use std::process::Command;

use serde::Deserialize;

use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;

const CLIPPY_LINT_TABLE: &[(&str, &str, &str)] = &[
    (
        "clippy::unwrap_used",
        "SR-L-UNWRAP",
        "return a typed error with ok_or(...)? or handle the Option/Result explicitly",
    ),
    (
        "clippy::unwrap_in_result",
        "SR-L-UNWRAP",
        "return a typed error with ok_or(...)? or handle the Option/Result explicitly",
    ),
    (
        "clippy::get_unwrap",
        "SR-L-UNWRAP",
        "return a typed error with ok_or(...)? or handle the Option/Result explicitly",
    ),
    (
        "clippy::expect_used",
        "SR-L-EXPECT",
        "propagate the error with ? instead of calling expect()",
    ),
    (
        "clippy::panic",
        "SR-L-PANIC",
        "return a typed Result error instead of panicking",
    ),
    (
        "clippy::panic_in_result_fn",
        "SR-L-PANIC",
        "return a typed Result error instead of panicking",
    ),
    (
        "clippy::todo",
        "SR-L-PANIC",
        "return a typed Result error instead of panicking",
    ),
    (
        "clippy::unimplemented",
        "SR-L-PANIC",
        "return a typed Result error instead of panicking",
    ),
    (
        "clippy::indexing_slicing",
        "SR-L-INDEXING",
        "use .get(...) with error handling or iterators instead of indexing/slicing",
    ),
    (
        "clippy::string_slice",
        "SR-L-STRING-SLICE",
        "use .get(...) or char/str iterators instead of byte slicing strings",
    ),
    (
        "clippy::arithmetic_side_effects",
        "SR-L-ARITHMETIC",
        "use checked_add/checked_sub/saturating_* arithmetic and handle overflow",
    ),
    (
        "clippy::as_conversions",
        "SR-L-AS-CONVERSION",
        "use From/TryFrom instead of `as` casts",
    ),
    (
        "clippy::cast_possible_truncation",
        "SR-L-CAST",
        "use TryFrom and handle out-of-range conversions explicitly",
    ),
    (
        "clippy::cast_sign_loss",
        "SR-L-CAST",
        "use TryFrom and handle out-of-range conversions explicitly",
    ),
    (
        "clippy::cast_possible_wrap",
        "SR-L-CAST",
        "use TryFrom and handle out-of-range conversions explicitly",
    ),
    (
        "clippy::allow_attributes",
        "SR-L-ALLOW-ATTR",
        "remove the lint suppression attribute and fix the underlying issue",
    ),
    (
        "clippy::allow_attributes_without_reason",
        "SR-L-ALLOW-ATTR",
        "remove the lint suppression attribute and fix the underlying issue",
    ),
    (
        "clippy::unreachable",
        "SR-L-UNREACHABLE",
        "model invariants with types or return an error instead of unreachable!()",
    ),
    (
        "clippy::exit",
        "SR-L-EXIT",
        "return std::process::ExitCode from main instead of calling process::exit",
    ),
    (
        "clippy::mem_forget",
        "SR-L-MEM-FORGET",
        "do not call mem::forget; use ManuallyDrop or redesign ownership if needed",
    ),
    (
        "clippy::dbg_macro",
        "SR-L-DBG",
        "remove the dbg!() macro call before finishing",
    ),
    (
        "clippy::wildcard_enum_match_arm",
        "SR-L-WILDCARD-MATCH",
        "match every enum variant explicitly instead of using a wildcard `_` arm",
    ),
    (
        "clippy::let_underscore_must_use",
        "SR-L-IGNORED-RESULT",
        "handle or propagate the Result/must_use value instead of discarding it",
    ),
    (
        "clippy::let_underscore_future",
        "SR-L-IGNORED-RESULT",
        "handle or propagate the Result/must_use value instead of discarding it",
    ),
    (
        "clippy::unused_result_ok",
        "SR-L-IGNORED-RESULT",
        "handle or propagate the Result/must_use value instead of discarding it",
    ),
    (
        "clippy::map_err_ignore",
        "SR-L-IGNORED-RESULT",
        "handle or propagate the Result/must_use value instead of discarding it",
    ),
    (
        "unused_must_use",
        "SR-L-IGNORED-RESULT",
        "handle or propagate the Result/must_use value instead of discarding it",
    ),
    (
        "clippy::large_futures",
        "SR-L-LARGE-FUTURE",
        "reduce future stack size below the clippy.toml threshold",
    ),
    (
        "clippy::disallowed_methods",
        "SR-L-DISALLOWED-METHOD",
        "use the approved capability or error-returning alternative named in clippy.toml",
    ),
    (
        "clippy::disallowed_types",
        "SR-L-DISALLOWED-TYPE",
        "use the approved capability-based type named in clippy.toml",
    ),
    (
        "clippy::redundant_clone",
        "SR-L-REDUNDANT-CLONE",
        "borrow or move the value instead of cloning it unnecessarily",
    ),
    (
        "unsafe_code",
        "SR-L-UNSAFE",
        "remove unsafe code; workspace source must be safe Rust",
    ),
    (
        "unsafe_op_in_unsafe_fn",
        "SR-L-UNSAFE",
        "remove unsafe code; workspace source must be safe Rust",
    ),
    (
        "static_mut_refs",
        "SR-L-UNSAFE",
        "remove unsafe code; workspace source must be safe Rust",
    ),
];

#[derive(Debug, Deserialize)]
struct CargoMessage {
    reason: String,
    message: Option<CompilerMessage>,
}

#[derive(Debug, Deserialize)]
struct CompilerMessage {
    level: String,
    message: String,
    code: Option<DiagnosticCode>,
    #[serde(default)]
    spans: Vec<DiagnosticSpan>,
}

#[derive(Debug, Deserialize)]
struct DiagnosticCode {
    code: String,
}

#[derive(Debug, Deserialize)]
struct DiagnosticSpan {
    file_name: String,
    line_start: u32,
    column_start: u32,
    #[serde(default)]
    is_primary: bool,
}

pub fn run_clippy(root: &Path, env: &ScrubbedEnv) -> (Vec<Finding>, bool) {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["clippy", "--workspace", "--all-targets", "--all-features", "--message-format=json"]);
    env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            return (
                vec![Finding::error(
                    "SR-L-OTHER",
                    format!("failed to invoke cargo clippy: {err}"),
                    "ensure cargo and the clippy component are installed and on PATH",
                )],
                false,
            );
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut findings = Vec::new();
    let mut seen_errors: usize = 0;
    for line in stdout.lines() {
        let Some((finding, is_error)) = parse_clippy_message(line) else {
            continue;
        };
        if is_error {
            seen_errors = seen_errors.saturating_add(1);
        }
        findings.push(finding);
    }

    let ok = output.status.success();
    if !ok && seen_errors == 0 {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let snippet = truncate_message(stderr.trim(), 500);
        findings.push(Finding::error(
            "SR-L-OTHER",
            format!("cargo clippy failed: {snippet}"),
            "fix the compiler or clippy error reported above",
        ));
    }

    (findings, ok)
}

fn parse_clippy_message(line: &str) -> Option<(Finding, bool)> {
    let msg = serde_json::from_str::<CargoMessage>(line).ok()?;
    if msg.reason != "compiler-message" {
        return None;
    }
    let diag = msg.message?;
    if diag.level != "error" && diag.level != "warning" {
        return None;
    }
    // Ignore harmless Windows sandbox incremental hard-link warning.
    if diag
        .message
        .contains("hard linking files in the incremental compilation cache failed")
    {
        return None;
    }
    // Skip rustc summary lines like "aborting due to 1 previous error".
    if diag.code.is_none() && diag.spans.is_empty() {
        return None;
    }

    let lint_code = diag
        .code
        .as_ref()
        .map_or("", |diag_code| diag_code.code.as_str());
    let (rule, hint) = map_clippy_lint(lint_code);
    let primary = diag
        .spans
        .iter()
        .find(|span| span.is_primary)
        .or_else(|| diag.spans.first());
    let file = primary.map(|span| span.file_name.replace('\\', "/"));
    let line_no = primary.map(|span| span.line_start);
    let col_no = primary.map(|span| span.column_start);

    let is_error = diag.level == "error";
    let finding = if is_error {
        Finding::error(rule, diag.message, hint)
    } else {
        Finding::warn(rule, diag.message, hint)
    }
    .with_opt_file(file)
    .with_span(line_no, col_no);

    Some((finding, is_error))
}

#[must_use]
pub fn map_clippy_lint(code: &str) -> (&'static str, &'static str) {
    CLIPPY_LINT_TABLE
        .iter()
        .find_map(|(lint, rule, hint)| (*lint == code).then_some((*rule, *hint)))
        .unwrap_or((
            "SR-L-OTHER",
            "fix the compiler or clippy diagnostic reported above",
        ))
}

fn truncate_message(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}
