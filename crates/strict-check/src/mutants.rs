use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::config::{LockFile, StrictRustConfig, normalize_line_endings};
use crate::env_scrub::ScrubbedEnv;
use crate::lock;
use crate::output::{Finding, Severity};
use crate::review::ReviewFile;
use crate::verify_git::{clean_git_path, resolve_merge_base, run_git_stdout_result};

pub struct MutationRequest<'a> {
    pub root: &'a Path,
    pub base: &'a str,
    pub env: &'a ScrubbedEnv,
    pub config: &'a StrictRustConfig,
    pub lock_doc: &'a LockFile,
    pub review_doc: Option<&'a ReviewFile>,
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

    if found == 0 && diff_has_code_lines(&diff) {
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
        review_doc: req.review_doc,
        tally: Tally {
            killed: 0,
            equivalent: 0,
            unresolved: 0,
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

fn collect_src_diff(root: &Path, base: &str, env: &ScrubbedEnv) -> Result<String, String> {
    let merge_base = resolve_merge_base(root, base, env)?;
    let mut combined = run_git_src_diff(root, env, &merge_base)?;
    let untracked = collect_untracked_src_diffs(root, env)?;
    if !untracked.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&untracked);
    }
    Ok(combined)
}

fn run_git_src_diff(root: &Path, env: &ScrubbedEnv, rev: &str) -> Result<String, String> {
    run_git_stdout_result(root, env, &[
        "diff", rev, "--", "crates/*/src/**", ":!crates/*/src/**/tests.rs", ":!crates/*/src/**/tests/**",
    ])
}

fn collect_untracked_src_diffs(root: &Path, env: &ScrubbedEnv) -> Result<String, String> {
    let stdout = run_git_stdout_result(
        root, env, &["ls-files", "--others", "--exclude-standard", "--", "crates/*/src/**"],
    )?;
    let test_excludes = lock::build_globset(&[
        String::from("crates/*/src/**/tests.rs"),
        String::from("crates/*/src/**/tests/**"),
    ])
    .map_err(|err| format!("failed to build test exclude globs: {err}"))?;

    let mut rel_paths: Vec<String> = stdout
        .lines()
        .map(clean_git_path)
        .filter(|rel| rel.ends_with(".rs") && !test_excludes.is_match(rel))
        .collect();
    rel_paths.sort();
    rel_paths.dedup();

    let mut out = String::new();
    for rel_path in rel_paths {
        if let Some(patch) = synthesize_new_file_diff(root, &rel_path)? {
            out.push_str(&patch);
        }
    }
    Ok(out)
}

fn synthesize_new_file_diff(root: &Path, rel_path: &str) -> Result<Option<String>, String> {
    let bytes = fs::read(root.join(rel_path))
        .map_err(|err| format!("failed to read untracked src file `{rel_path}`: {err}"))?;
    let normalized = normalize_line_endings(&bytes);
    let text = String::from_utf8_lossy(&normalized);
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return Ok(None);
    }
    let mut patch = format!(
        "diff --git a/{rel_path} b/{rel_path}\n\
         new file mode 100644\n\
         --- /dev/null\n\
         +++ b/{rel_path}\n\
         @@ -0,0 +1,{} @@\n",
        lines.len()
    );
    for line in lines {
        patch.push('+');
        patch.push_str(line);
        patch.push('\n');
    }
    Ok(Some(patch))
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
    let filterset = build_nextest_filterset(&req.lock_doc.tests.names);
    let mut cmd = Command::new("cargo");
    cmd.current_dir(req.root).args([
        "mutants", "--no-config", "--in-diff", "target/strict-rust/sr.diff",
        "--test-tool", "nextest", "--timeout", "60", "--no-shuffle", "-o", "target/strict-rust",
    ]);
    if !filterset.is_empty() {
        cmd.args(["--", "-E", &filterset]);
    }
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

#[must_use]
pub fn build_nextest_filterset(test_names: &[String]) -> String {
    let mut clauses = Vec::new();
    for name in test_names {
        if let Some((bin, test)) = name.split_once("::") {
            clauses.push(format!("(binary(={bin}) & test(={test}))"));
        } else {
            clauses.push(format!("test(={name})"));
        }
    }
    clauses.join(" | ")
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
            Some(pat) if !pat.trim().is_empty() => excludes.push(pat.to_owned()),
            _ => findings.push(Finding::error("SR-M-SURVIVOR", "`.cargo/mutants.toml` `exclude_re` entries must be non-empty strings", "remove empty or non-string entries from `exclude_re`").with_file(".cargo/mutants.toml")),
        }
    }
}

struct OutcomeCtx<'a> {
    config_excludes: &'a [String],
    review_doc: Option<&'a ReviewFile>,
    tally: Tally,
    findings: &'a mut Vec<Finding>,
    unresolved_findings: &'a mut Vec<Finding>,
}

fn record_mutant_outcome(ctx: &mut OutcomeCtx<'_>, outcome: MutantOutcome) {
    if outcome.scenario.as_str() == Some("Baseline") || outcome.scenario.get("Baseline").is_some() {
        if outcome.summary != "Success" {
            ctx.findings.push(Finding::error("SR-T-FAIL", format!("cargo-mutants baseline run failed ({})", outcome.summary), "ensure all locked tests pass before mutation testing").with_file("target/strict-rust/mutants.out/outcomes.json"));
        }
        return;
    }

    let Some(mutant_val) = outcome.scenario.get("Mutant") else {
        return;
    };
    let Ok(mutant) = serde_json::from_value::<MutantInfo>(mutant_val.clone()) else {
        return;
    };
    let file = mutant.file.replace('\\', "/");
    let line = mutant.span.as_ref().map(|span| span.start.line);
    let col = mutant.span.as_ref().map(|span| span.start.column);
    let fn_name = mutant
        .function
        .as_ref()
        .map_or("", |func| func.function_name.as_str());
    let desc = if fn_name.is_empty() {
        mutant.replacement.clone()
    } else {
        format!("in {fn_name}: {}", mutant.replacement)
    };

    match outcome.summary.as_str() {
        "CaughtMutant" => ctx.tally.killed = ctx.tally.killed.saturating_add(1),
        "MissedMutant"
            if is_approved_equivalent(&desc, &mutant.replacement, ctx.config_excludes, ctx.review_doc) =>
        {
            ctx.tally.equivalent = ctx.tally.equivalent.saturating_add(1);
        }
        "MissedMutant" => {
            ctx.tally.unresolved = ctx.tally.unresolved.saturating_add(1);
            ctx.unresolved_findings.push(Finding::error("SR-M-SURVIVOR", format!("surviving mutant: {desc}"), "strengthen locked tests (via Verifier + Test-reviewer + human lock) to kill this mutant").with_file(file).with_span(line, col));
        }
        "Timeout" => {
            ctx.tally.unresolved = ctx.tally.unresolved.saturating_add(1);
            ctx.unresolved_findings.push(Finding::error("SR-M-SURVIVOR", format!("mutant timed out before being killed: {desc}"), "investigate the timeout or tighten the test suite").with_file(file).with_span(line, col));
        }
        "Unviable" => {}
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

fn is_approved_equivalent(
    desc: &str,
    replacement: &str,
    config_excludes: &[String],
    review_doc: Option<&ReviewFile>,
) -> bool {
    let Some(review) = review_doc else {
        return false;
    };
    let in_review = review.equivalent_mutants.iter().any(|eq| {
        let pat = eq.mutant.trim();
        !pat.is_empty() && (desc.contains(pat) || replacement.contains(pat))
    });
    let in_config = config_excludes.iter().any(|raw_pat| {
        let pat = raw_pat.trim();
        !pat.is_empty() && (desc.contains(pat) || replacement.contains(pat))
    });
    in_review && in_config
}

fn diff_has_code_lines(diff: &str) -> bool {
    diff.lines().any(|line| {
        if let Some(added) = line.strip_prefix('+')
            && !added.starts_with("++")
        {
            let trimmed = added.trim();
            return !trimmed.is_empty() && !trimmed.starts_with("//");
        }
        false
    })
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
    fn builds_nextest_filterset_from_locked_names() {
        let names = vec![
            String::from("app_core::tests::sr_001_a"),
            String::from("behaviour::sr_002_b"),
        ];
        assert_eq!(
            build_nextest_filterset(&names),
            "(binary(=app_core) & test(=tests::sr_001_a)) | (binary(=behaviour) & test(=sr_002_b))"
        );
    }

    #[test]
    fn approved_equivalent_rejects_empty_and_reversed_patterns() {
        let review = ReviewFile {
            schema: 1,
            verdict: String::from("pass"),
            reviewer: crate::review::ReviewerMeta {
                tool: String::from("claude"),
                model: String::from("m"),
                fresh_session: true,
            },
            files: std::collections::BTreeMap::new(),
            scenarios: Vec::new(),
            problems: Vec::new(),
            equivalent_mutants: vec![crate::review::EquivalentMutant {
                mutant: String::new(),
                reason: String::from("empty"),
            }],
        };
        assert!(!is_approved_equivalent(
            "in foo: 1",
            "1",
            &[String::new()],
            Some(&review),
        ));

        let review_rev = ReviewFile {
            equivalent_mutants: vec![crate::review::EquivalentMutant {
                mutant: String::from("replace bar with 1"),
                reason: String::from("other fn"),
            }],
            ..review
        };
        assert!(!is_approved_equivalent(
            "in foo: 1",
            "1",
            &[String::from("1")],
            Some(&review_rev),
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
