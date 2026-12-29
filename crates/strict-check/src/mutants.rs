use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::config::StrictRustConfig;
use crate::env_scrub::ScrubbedEnv;
use crate::mutants_diff::{collect_src_diff, diff_has_code_lines};
use crate::output::{Finding, Severity};

pub struct MutationRequest<'a> {
    pub root: &'a Path,
    pub base: &'a str,
    pub env: &'a ScrubbedEnv,
    pub config: &'a StrictRustConfig,
}

#[derive(Debug, Clone)]
pub struct MutationSummary {
    pub ran: bool,
    pub found: usize,
    pub killed: usize,
    pub equivalent: usize,
    pub unresolved: usize,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Deserialize)]
struct OutcomesFile {
    #[serde(default)]
    outcomes: Vec<MutantOutcome>,
}

#[derive(Debug, Deserialize)]
struct MutantOutcome {
    scenario: serde_json::Value,
    summary: String,
}

#[derive(Debug, Deserialize)]
struct MutantInfo {
    file: String,
    replacement: String,
    #[serde(default)]
    span: Option<MutantSpan>,
    #[serde(default)]
    function: Option<MutantFunction>,
}

#[derive(Debug, Deserialize)]
struct MutantSpan {
    start: MutantPos,
}

#[derive(Debug, Deserialize)]
struct MutantPos {
    line: u32,
    column: u32,
}

#[derive(Debug, Deserialize)]
struct MutantFunction {
    function_name: String,
}

struct Tally {
    killed: usize,
    equivalent: usize,
    unresolved: usize,
    unviable: usize,
}

#[must_use]
pub fn run_mutation_gate(req: &MutationRequest<'_>) -> MutationSummary {
    let mut findings = Vec::new();
    let config_excludes = load_and_validate_mutants_excludes(req.root, &mut findings);

    let diff = match collect_src_diff(req.root, req.base, req.env) {
        Ok(diff) => diff,
        Err(err) => {
            findings.push(Finding::error(
                "SR-M-NONE",
                format!("failed to collect src/ diff for mutation testing: {err}"),
                "ensure git is available and --base points to a valid git revision",
            ).with_file("target/strict-rust/sr.diff"));
            return empty_summary(false, findings);
        }
    };
    if diff.trim().is_empty() {
        return empty_summary(false, findings);
    }

    let Some(mutants_out_dir) = prepare_diff_file(req.root, &diff, &mut findings) else {
        return empty_summary(false, findings);
    };
    let Some(outcomes) = invoke_cargo_mutants(req, &mutants_out_dir, &mut findings) else {
        return empty_summary(true, findings);
    };

    let tally = tally_outcomes(req, outcomes, &config_excludes, &mut findings);
    let found = tally
        .killed
        .saturating_add(tally.equivalent)
        .saturating_add(tally.unresolved);

    if found == 0 && tally.unviable == 0 && diff_has_code_lines(&diff) {
        findings.push(Finding::error(
            "SR-M-NONE",
            "src/ changed, but cargo-mutants found zero mutants",
            "ensure changed implementation code is reachable and not excluded from mutation testing",
        ).with_file("target/strict-rust/sr.diff"));
    }

    check_mutation_score(
        tally.killed,
        found.saturating_sub(tally.equivalent),
        req.config.mutation.score_soft_floor,
        &mut findings,
    );

    MutationSummary {
        ran: true,
        found,
        killed: tally.killed,
        equivalent: tally.equivalent,
        unresolved: tally.unresolved,
        findings,
    }
}

fn tally_outcomes(
    req: &MutationRequest<'_>,
    outcomes: OutcomesFile,
    config_excludes: &[String],
    findings: &mut Vec<Finding>,
) -> Tally {
    let mut unresolved_findings = Vec::new();
    let mut outcome_ctx = OutcomeCtx {
        config_excludes,
        tally: Tally {
            killed: 0,
            equivalent: 0,
            unresolved: 0,
            unviable: 0,
        },
        findings,
        unresolved_findings: &mut unresolved_findings,
    };
    for outcome in outcomes.outcomes {
        record_mutant_outcome(&mut outcome_ctx, outcome);
    }
    let tally = outcome_ctx.tally;
    emit_unresolved_findings(
        tally.unresolved,
        req.config.mutation.unresolved_survivors_max,
        unresolved_findings,
        findings,
    );
    tally
}

fn empty_summary(ran: bool, findings: Vec<Finding>) -> MutationSummary {
    MutationSummary {
        ran,
        found: 0,
        killed: 0,
        equivalent: 0,
        unresolved: 0,
        findings,
    }
}

fn prepare_diff_file(root: &Path, diff: &str, findings: &mut Vec<Finding>) -> Option<PathBuf> {
    let out_dir = root.join("target").join("strict-rust");
    if let Err(err) = fs::create_dir_all(&out_dir) {
        findings.push(Finding::error(
            "SR-M-NONE",
            format!("failed to create target/strict-rust directory: {err}"),
            "check write permissions on target/",
        ).with_file("target/strict-rust"));
        return None;
    }
    let diff_path = out_dir.join("sr.diff");
    if let Err(err) = fs::write(&diff_path, diff) {
        findings.push(Finding::error(
            "SR-M-NONE",
            format!("failed to write mutation diff: {err}"),
            "check write permissions on target/strict-rust/sr.diff",
        ).with_file("target/strict-rust/sr.diff"));
        return None;
    }
    // Clear previous mutants.out so stale outcomes are never read.
    let mutants_out_dir = out_dir.join("mutants.out");
    if mutants_out_dir.exists() {
        let _remove_res = fs::remove_dir_all(&mutants_out_dir);
    }
    Some(mutants_out_dir)
}

fn invoke_cargo_mutants(
    req: &MutationRequest<'_>,
    mutants_out_dir: &Path,
    findings: &mut Vec<Finding>,
) -> Option<OutcomesFile> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(req.root).args([
        "mutants", "--workspace", "--all-features", "--no-config", "--in-diff", "target/strict-rust/sr.diff",
        "--test-tool", "nextest", "--timeout", "60", "--no-shuffle", "-o", "target/strict-rust",
        "--", "--ignore-default-filter",
    ]);
    req.env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            findings.push(Finding::error(
                "SR-M-SURVIVOR",
                format!("failed to invoke cargo mutants: {err}"),
                "install cargo-mutants: cargo install --locked cargo-mutants",
            ));
            return None;
        }
    };

    let outcomes_path = mutants_out_dir.join("outcomes.json");
    let Ok(outcomes_text) = fs::read_to_string(&outcomes_path) else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let snippet: String = format!("{stderr}\n{stdout}").trim().chars().take(600).collect();
        findings.push(Finding::error(
            "SR-M-NONE",
            format!("cargo mutants did not produce outcomes.json: {snippet}"),
            "ensure cargo-mutants and cargo-nextest are installed and tests compile",
        ).with_file("target/strict-rust/mutants.out/outcomes.json"));
        return None;
    };

    serde_json::from_str::<OutcomesFile>(&outcomes_text).map_or_else(
        |err| {
            findings.push(Finding::error(
                "SR-M-NONE",
                format!("failed to parse cargo-mutants outcomes.json: {err}"),
                "inspect target/strict-rust/mutants.out/outcomes.json",
            ).with_file("target/strict-rust/mutants.out/outcomes.json"));
            None
        },
        Some,
    )
}

fn load_and_validate_mutants_excludes(root: &Path, findings: &mut Vec<Finding>) -> Vec<String> {
    let path = root.join(".cargo").join("mutants.toml");
    if !path.exists() {
        return Vec::new();
    }
    let content = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            findings.push(Finding::error("SR-M-NONE", format!("failed to read .cargo/mutants.toml: {err}"), "fix permissions on .cargo/mutants.toml").with_file(".cargo/mutants.toml"));
            return Vec::new();
        }
    };
    let value: toml::Value = match toml::from_str(&content) {
        Ok(parsed) => parsed,
        Err(err) => {
            findings.push(Finding::error("SR-M-NONE", format!("failed to parse .cargo/mutants.toml: {err}"), "fix TOML syntax in .cargo/mutants.toml").with_file(".cargo/mutants.toml"));
            return Vec::new();
        }
    };
    let Some(table) = value.as_table() else {
        findings.push(Finding::error("SR-M-SURVIVOR", ".cargo/mutants.toml root must be a TOML table", "keep only `exclude_re = [...]` in .cargo/mutants.toml").with_file(".cargo/mutants.toml"));
        return Vec::new();
    };

    let mut excludes = Vec::new();
    for (key, val) in table {
        if key != "exclude_re" {
            findings.push(Finding::error("SR-M-SURVIVOR", format!("disallowed key `{key}` in .cargo/mutants.toml; only `exclude_re` is permitted"), "remove unauthorized keys from .cargo/mutants.toml").with_file(".cargo/mutants.toml"));
            continue;
        }
        collect_valid_exclude_re(val, &mut excludes, findings);
    }
    excludes
}

fn collect_valid_exclude_re(
    val: &toml::Value,
    excludes: &mut Vec<String>,
    findings: &mut Vec<Finding>,
) {
    let Some(items) = val.as_array() else {
        findings.push(Finding::error("SR-M-SURVIVOR", "`.cargo/mutants.toml` `exclude_re` must be an array of non-empty strings", "set `exclude_re = [\"...\"]` with non-empty patterns").with_file(".cargo/mutants.toml"));
        return;
    };
    for item in items {
        match item.as_str() {
            Some(pat) if is_specific_exclude_pattern(pat) => excludes.push(pat.trim().to_owned()),
            Some(pat) => findings.push(Finding::error("SR-M-SURVIVOR", format!("overly broad or invalid `.cargo/mutants.toml` `exclude_re` entry `{pat}`"), "scope each entry to at least 8 chars containing `file: ...` or `in fn_name: <replacement>`").with_file(".cargo/mutants.toml")),
            None => findings.push(Finding::error("SR-M-SURVIVOR", "`.cargo/mutants.toml` `exclude_re` entries must be non-empty strings", "remove empty or non-string entries from `exclude_re`").with_file(".cargo/mutants.toml")),
        }
    }
}

struct OutcomeCtx<'a> {
    config_excludes: &'a [String],
    tally: Tally,
    findings: &'a mut Vec<Finding>,
    unresolved_findings: &'a mut Vec<Finding>,
}

fn record_mutant_outcome(ctx: &mut OutcomeCtx<'_>, outcome: MutantOutcome) {
    if outcome.scenario.as_str() == Some("Baseline") || outcome.scenario.get("Baseline").is_some() {
        if outcome.summary != "Success" {
            ctx.findings.push(Finding::error("SR-T-FAIL", format!("cargo-mutants baseline run failed ({})", outcome.summary), "ensure all tests pass before mutation testing").with_file("target/strict-rust/mutants.out/outcomes.json"));
        }
        return;
    }

    let Some(mutant_val) = outcome.scenario.get("Mutant") else {
        return;
    };
    let mutant = match serde_json::from_value::<MutantInfo>(mutant_val.clone()) {
        Ok(parsed) => parsed,
        Err(err) => {
            ctx.findings.push(Finding::error("SR-M-NONE", format!("failed to parse mutant record in outcomes.json: {err}"), "inspect target/strict-rust/mutants.out/outcomes.json").with_file("target/strict-rust/mutants.out/outcomes.json"));
            return;
        }
    };
    let file = mutant.file.replace('\\', "/");
    let line = mutant.span.as_ref().map(|span| span.start.line);
    let col = mutant.span.as_ref().map(|span| span.start.column);
    let fn_name = mutant
        .function
        .as_ref()
        .map_or("", |func| func.function_name.as_str());
    let desc = if fn_name.is_empty() {
        format!("{file}: {}", mutant.replacement)
    } else {
        format!("{file}: in {fn_name}: {}", mutant.replacement)
    };

    match outcome.summary.as_str() {
        "CaughtMutant" => ctx.tally.killed = ctx.tally.killed.saturating_add(1),
        "MissedMutant"
            if is_approved_equivalent(&desc, ctx.config_excludes) =>
        {
            ctx.tally.equivalent = ctx.tally.equivalent.saturating_add(1);
        }
        "MissedMutant" => {
            ctx.tally.unresolved = ctx.tally.unresolved.saturating_add(1);
            ctx.unresolved_findings.push(Finding::error("SR-M-SURVIVOR", format!("surviving mutant: {desc}"), "strengthen tests to kill this mutant, or record an approved equivalent mutant in .cargo/mutants.toml").with_file(file).with_span(line, col));
        }
        "Timeout" => {
            ctx.tally.unresolved = ctx.tally.unresolved.saturating_add(1);
            ctx.unresolved_findings.push(Finding::error("SR-M-SURVIVOR", format!("mutant timed out before being killed: {desc}"), "investigate the timeout or tighten the test suite").with_file(file).with_span(line, col));
        }
        "Unviable" => ctx.tally.unviable = ctx.tally.unviable.saturating_add(1),
        _ => {
            ctx.tally.unresolved = ctx.tally.unresolved.saturating_add(1);
            ctx.unresolved_findings.push(Finding::error("SR-M-SURVIVOR", format!("unresolved mutant ({}): {desc}", outcome.summary), "inspect target/strict-rust/mutants.out for details").with_file(file).with_span(line, col));
        }
    }
}

fn emit_unresolved_findings(
    unresolved: usize,
    max_allowed: u64,
    unresolved_findings: Vec<Finding>,
    findings: &mut Vec<Finding>,
) {
    let max_usize = usize::try_from(max_allowed).unwrap_or(usize::MAX);
    let within_budget = unresolved <= max_usize;
    for mut finding in unresolved_findings {
        if within_budget {
            finding.severity = Severity::Warn;
        }
        findings.push(finding);
    }
}

fn is_approved_equivalent(desc: &str, config_excludes: &[String]) -> bool {
    config_excludes
        .iter()
        .map(|raw| raw.trim())
        .any(|pat| is_specific_exclude_pattern(pat) && desc.contains(pat))
}

fn is_specific_exclude_pattern(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() < 8 {
        return false;
    }
    let Some((left, right)) = trimmed.split_once(": ") else {
        return false;
    };
    let lhs = left.trim();
    let rhs = right.trim();
    if lhs.starts_with('.') || rhs.len() < 4 {
        return false;
    }
    if let Some(stem) = lhs.strip_suffix(".rs") {
        if stem.len() < 2 {
            return false;
        }
        return if rhs.starts_with("in ") {
            rhs.split_once(": ").is_some_and(|(fn_part, repl)| {
                fn_part.trim().len() >= 5 && repl.trim().len() >= 2
            })
        } else {
            true
        };
    }
    lhs.starts_with("in ") && lhs.len() >= 5
}

fn check_mutation_score(killed: usize, denom: usize, soft_floor: f64, findings: &mut Vec<Finding>) {
    if denom == 0 {
        return;
    }
    let (Ok(killed_u32), Ok(denom_u32)) = (u32::try_from(killed), u32::try_from(denom)) else {
        findings.push(Finding::warn(
            "SR-M-SCORE",
            "mutant count exceeded u32 range; mutation score omitted",
            "inspect target/strict-rust/mutants.out for details",
        ));
        return;
    };
    let score = f64::from(killed_u32) / f64::from(denom_u32);
    if score < soft_floor {
        let pct = (score * 100.0).round();
        let floor_pct = (soft_floor * 100.0).round();
        findings.push(Finding::warn(
            "SR-M-SCORE",
            format!("mutation score {pct:.0}% is below soft floor {floor_pct:.0}%"),
            "add stronger behaviour and property tests to improve mutation score",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_equivalent_rejects_empty_and_broad_patterns() {
        assert!(!is_approved_equivalent("crates/a/src/lib.rs: in foo: 1", &[String::new()]));
        for broad in [
            "0",
            "return",
            "true",
            ": true",
            "Some(",
            "in a",
            "Ok(())",
            "Default::default()",
            ".rs: in a",
            "crates/a/src/lib.rs: in foo",
        ] {
            assert!(
                !is_approved_equivalent("crates/a/src/lib.rs: in alpha: Some(true)", &[String::from(broad)]),
                "expected `{broad}` to be rejected"
            );
        }
        assert!(is_approved_equivalent(
            "crates/a/src/lib.rs: in foo: replace foo with 0",
            &[String::from("crates/a/src/lib.rs: in foo: replace foo with 0")],
        ));
    }

    #[test]
    fn validates_mutants_toml_strictly() {
        let Ok(tmp) = tempfile::TempDir::new() else {
            return;
        };
        if fs::create_dir_all(tmp.path().join(".cargo")).is_err() {
            return;
        }
        if fs::write(
            tmp.path().join(".cargo/mutants.toml"),
            "exclude_globs = [\"crates/**\"]\nexclude_re = [\"\"]\n",
        )
        .is_err()
        {
            return;
        }
        let mut findings = Vec::new();
        let excludes = load_and_validate_mutants_excludes(tmp.path(), &mut findings);
        assert!(excludes.is_empty());
        assert!(findings.len() >= 2);
    }
}
