use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::config::{LockFile, StrictRustConfig};
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;
use crate::review::ReviewFile;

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

#[derive(Debug, Deserialize, Default)]
struct MutantsConfigToml {
    #[serde(default)]
    exclude_re: Vec<String>,
}

struct Tally {
    killed: usize,
    equivalent: usize,
    unresolved: usize,
}

#[must_use]
pub fn run_mutation_gate(req: &MutationRequest<'_>) -> MutationSummary {
    let mut findings = Vec::new();
    let Some(diff) = collect_src_diff(req.root, req.base, req.env) else {
        return empty_summary(false, findings);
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

    let config_excludes = load_mutants_excludes(req.root);
    let mut outcome_ctx = OutcomeCtx {
        config_excludes: &config_excludes,
        review_doc: req.review_doc,
        tally: Tally {
            killed: 0,
            equivalent: 0,
            unresolved: 0,
        },
        findings: &mut findings,
    };
    for outcome in outcomes.outcomes {
        record_mutant_outcome(&mut outcome_ctx, outcome);
    }
    let tally = outcome_ctx.tally;
    let found = tally
        .killed
        .saturating_add(tally.equivalent)
        .saturating_add(tally.unresolved);

    if found == 0 && diff_has_code_lines(&diff) {
        findings.push(
            Finding::error(
                "SR-M-NONE",
                "src/ changed, but cargo-mutants found zero mutants",
                "ensure changed implementation code is reachable and not excluded from mutation testing",
            )
            .with_file("target/strict-rust/sr.diff"),
        );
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

fn collect_src_diff(root: &Path, base: &str, env: &ScrubbedEnv) -> Option<String> {
    let range = format!("{base}...HEAD");
    if let Some(diff) = run_git_diff(root, env, &range)
        && !diff.trim().is_empty()
    {
        return Some(diff);
    }
    run_git_diff(root, env, base)
}

fn run_git_diff(root: &Path, env: &ScrubbedEnv, rev: &str) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(root).args([
        "diff",
        rev,
        "--",
        "crates/*/src/**",
        ":!crates/*/src/**/tests.rs",
    ]);
    env.apply_to_command(&mut cmd);
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn prepare_diff_file(root: &Path, diff: &str, findings: &mut Vec<Finding>) -> Option<PathBuf> {
    let out_dir = root.join("target").join("strict-rust");
    if let Err(err) = fs::create_dir_all(&out_dir) {
        findings.push(
            Finding::error(
                "SR-M-NONE",
                format!("failed to create target/strict-rust directory: {err}"),
                "check write permissions on target/",
            )
            .with_file("target/strict-rust"),
        );
        return None;
    }

    let diff_path = out_dir.join("sr.diff");
    if let Err(err) = fs::write(&diff_path, diff) {
        findings.push(
            Finding::error(
                "SR-M-NONE",
                format!("failed to write mutation diff: {err}"),
                "check write permissions on target/strict-rust/sr.diff",
            )
            .with_file("target/strict-rust/sr.diff"),
        );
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
        "mutants", "--in-diff", "target/strict-rust/sr.diff", "--test-tool", "nextest",
        "--timeout", "60", "--no-shuffle", "-o", "target/strict-rust",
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
    let outcomes_text = match fs::read_to_string(&outcomes_path) {
        Ok(text) => text,
        Err(_) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let snippet: String = format!("{stderr}\n{stdout}").trim().chars().take(600).collect();
            findings.push(
                Finding::error(
                    "SR-M-NONE",
                    format!("cargo mutants did not produce outcomes.json: {snippet}"),
                    "ensure cargo-mutants and cargo-nextest are installed and tests compile",
                )
                .with_file("target/strict-rust/mutants.out/outcomes.json"),
            );
            return None;
        }
    };

    match serde_json::from_str::<OutcomesFile>(&outcomes_text) {
        Ok(parsed) => Some(parsed),
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-M-NONE",
                    format!("failed to parse cargo-mutants outcomes.json: {err}"),
                    "inspect target/strict-rust/mutants.out/outcomes.json",
                )
                .with_file("target/strict-rust/mutants.out/outcomes.json"),
            );
            None
        }
    }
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

fn load_mutants_excludes(root: &Path) -> Vec<String> {
    let path = root.join(".cargo").join("mutants.toml");
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(parsed) = toml::from_str::<MutantsConfigToml>(&content) else {
        return Vec::new();
    };
    parsed.exclude_re
}

struct OutcomeCtx<'a> {
    config_excludes: &'a [String],
    review_doc: Option<&'a ReviewFile>,
    tally: Tally,
    findings: &'a mut Vec<Finding>,
}

fn record_mutant_outcome(ctx: &mut OutcomeCtx<'_>, outcome: MutantOutcome) {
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
            ctx.findings.push(Finding::error("SR-M-SURVIVOR", format!("surviving mutant: {desc}"), "strengthen locked tests (via Verifier + Test-reviewer + human lock) to kill this mutant").with_file(file).with_span(line, col));
        }
        "Timeout" => {
            ctx.tally.unresolved = ctx.tally.unresolved.saturating_add(1);
            ctx.findings.push(Finding::error("SR-M-SURVIVOR", format!("mutant timed out before being killed: {desc}"), "investigate the timeout or tighten the test suite").with_file(file).with_span(line, col));
        }
        "Unviable" => {}
        _ => {
            ctx.tally.unresolved = ctx.tally.unresolved.saturating_add(1);
            ctx.findings.push(Finding::error("SR-M-SURVIVOR", format!("unresolved mutant ({}): {desc}", outcome.summary), "inspect target/strict-rust/mutants.out for details").with_file(file).with_span(line, col));
        }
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
        desc.contains(&eq.mutant)
            || replacement.contains(&eq.mutant)
            || eq.mutant.contains(replacement)
    });
    let in_config = config_excludes
        .iter()
        .any(|pat| desc.contains(pat) || replacement.contains(pat));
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
}
