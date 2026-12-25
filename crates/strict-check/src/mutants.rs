use std::fs;
use std::path::Path;
use std::process::Command;

use serde::Deserialize;

use crate::config::{LockFile, StrictRustConfig};
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;
use crate::review::ReviewFile;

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

#[must_use]
pub fn run_mutation_gate(
    root: &Path,
    base: &str,
    env: &ScrubbedEnv,
    config: &StrictRustConfig,
    lock_doc: &LockFile,
    review_doc: Option<&ReviewFile>,
) -> MutationSummary {
    let mut findings = Vec::new();
    let Some(diff) = collect_src_diff(root, base, env) else {
        return MutationSummary {
            ran: false,
            found: 0,
            killed: 0,
            equivalent: 0,
            unresolved: 0,
            findings,
        };
    };
    if diff.trim().is_empty() {
        return MutationSummary {
            ran: false,
            found: 0,
            killed: 0,
            equivalent: 0,
            unresolved: 0,
            findings,
        };
    }

    let out_dir = root.join("target").join("strict-rust");
    if let Err(err) = fs::create_dir_all(&out_dir) {
        findings.push(Finding::error(
            "SR-M-NONE",
            Some(String::from("target/strict-rust")),
            None,
            None,
            format!("failed to create target/strict-rust directory: {err}"),
            "check write permissions on target/",
        ));
        return MutationSummary {
            ran: false,
            found: 0,
            killed: 0,
            equivalent: 0,
            unresolved: 0,
            findings,
        };
    }

    let diff_path = out_dir.join("sr.diff");
    if let Err(err) = fs::write(&diff_path, &diff) {
        findings.push(Finding::error(
            "SR-M-NONE",
            Some(String::from("target/strict-rust/sr.diff")),
            None,
            None,
            format!("failed to write mutation diff: {err}"),
            "check write permissions on target/strict-rust/sr.diff",
        ));
        return MutationSummary {
            ran: false,
            found: 0,
            killed: 0,
            equivalent: 0,
            unresolved: 0,
            findings,
        };
    }

    // Clear previous mutants.out so stale outcomes are never read.
    let mutants_out_dir = out_dir.join("mutants.out");
    if mutants_out_dir.exists() {
        let _remove_res = fs::remove_dir_all(&mutants_out_dir);
    }

    let filterset = build_nextest_filterset(&lock_doc.tests.names);
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args([
        "mutants",
        "--in-diff",
        "target/strict-rust/sr.diff",
        "--test-tool",
        "nextest",
        "--timeout",
        "60",
        "--no-shuffle",
        "-o",
        "target/strict-rust",
    ]);
    if !filterset.is_empty() {
        cmd.args(["--", "-E", &filterset]);
    }
    env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            findings.push(Finding::error(
                "SR-M-SURVIVOR",
                None,
                None,
                None,
                format!("failed to invoke cargo mutants: {err}"),
                "install cargo-mutants: cargo install --locked cargo-mutants",
            ));
            return MutationSummary {
                ran: true,
                found: 0,
                killed: 0,
                equivalent: 0,
                unresolved: 0,
                findings,
            };
        }
    };

    let outcomes_path = mutants_out_dir.join("outcomes.json");
    let outcomes_text = match fs::read_to_string(&outcomes_path) {
        Ok(t) => t,
        Err(_) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let snippet: String = format!("{stderr}\n{stdout}").trim().chars().take(600).collect();
            findings.push(Finding::error(
                "SR-M-NONE",
                Some(String::from("target/strict-rust/mutants.out/outcomes.json")),
                None,
                None,
                format!("cargo mutants did not produce outcomes.json: {snippet}"),
                "ensure cargo-mutants and cargo-nextest are installed and tests compile",
            ));
            return MutationSummary {
                ran: true,
                found: 0,
                killed: 0,
                equivalent: 0,
                unresolved: 0,
                findings,
            };
        }
    };

    let outcomes: OutcomesFile = match serde_json::from_str(&outcomes_text) {
        Ok(o) => o,
        Err(err) => {
            findings.push(Finding::error(
                "SR-M-NONE",
                Some(String::from("target/strict-rust/mutants.out/outcomes.json")),
                None,
                None,
                format!("failed to parse cargo-mutants outcomes.json: {err}"),
                "inspect target/strict-rust/mutants.out/outcomes.json",
            ));
            return MutationSummary {
                ran: true,
                found: 0,
                killed: 0,
                equivalent: 0,
                unresolved: 0,
                findings,
            };
        }
    };

    let config_excludes = load_mutants_excludes(root);
    let mut killed: usize = 0;
    let mut equivalent: usize = 0;
    let mut unresolved: usize = 0;

    for outcome in outcomes.outcomes {
        let Some(mutant_val) = outcome.scenario.get("Mutant") else {
            continue;
        };
        let Ok(mutant) = serde_json::from_value::<MutantInfo>(mutant_val.clone()) else {
            continue;
        };
        let file = mutant.file.replace('\\', "/");
        let line = mutant.span.as_ref().map(|s| s.start.line);
        let col = mutant.span.as_ref().map(|s| s.start.column);
        let fn_name = mutant
            .function
            .as_ref()
            .map_or("", |f| f.function_name.as_str());
        let desc = if fn_name.is_empty() {
            mutant.replacement.clone()
        } else {
            format!("in {fn_name}: {}", mutant.replacement)
        };

        match outcome.summary.as_str() {
            "CaughtMutant" => killed = killed.saturating_add(1),
            "MissedMutant" => {
                if is_approved_equivalent(&desc, &mutant.replacement, &config_excludes, review_doc)
                {
                    equivalent = equivalent.saturating_add(1);
                } else {
                    unresolved = unresolved.saturating_add(1);
                    findings.push(Finding::error(
                        "SR-M-SURVIVOR",
                        Some(file),
                        line,
                        col,
                        format!("surviving mutant: {desc}"),
                        "strengthen locked tests (via Verifier + Test-reviewer + human lock) to kill this mutant",
                    ));
                }
            }
            "Timeout" => {
                unresolved = unresolved.saturating_add(1);
                findings.push(Finding::error(
                    "SR-M-SURVIVOR",
                    Some(file),
                    line,
                    col,
                    format!("mutant timed out before being killed: {desc}"),
                    "investigate the timeout or tighten the test suite",
                ));
            }
            "Unviable" => {}
            _ => {
                unresolved = unresolved.saturating_add(1);
                findings.push(Finding::error(
                    "SR-M-SURVIVOR",
                    Some(file),
                    line,
                    col,
                    format!("unresolved mutant ({}): {desc}", outcome.summary),
                    "inspect target/strict-rust/mutants.out for details",
                ));
            }
        }
    }

    let found = killed
        .saturating_add(equivalent)
        .saturating_add(unresolved);

    if found == 0 && diff_has_code_lines(&diff) {
        findings.push(Finding::error(
            "SR-M-NONE",
            Some(String::from("target/strict-rust/sr.diff")),
            None,
            None,
            "src/ changed, but cargo-mutants found zero mutants",
            "ensure changed implementation code is reachable and not excluded from mutation testing",
        ));
    }

    let denom = found.saturating_sub(equivalent);
    if denom > 0 {
        let score = f64::from(u32::try_from(killed).unwrap_or(u32::MAX))
            / f64::from(u32::try_from(denom).unwrap_or(1));
        if score < config.mutation.score_soft_floor {
            let pct = (score * 100.0).round();
            let floor_pct = (config.mutation.score_soft_floor * 100.0).round();
            findings.push(Finding::warn(
                "SR-M-SCORE",
                None,
                None,
                None,
                format!("mutation score {pct:.0}% is below soft floor {floor_pct:.0}%"),
                "add stronger behaviour and property tests to improve mutation score",
            ));
        }
    }

    MutationSummary {
        ran: true,
        found,
        killed,
        equivalent,
        unresolved,
        findings,
    }
}

fn collect_src_diff(root: &Path, base: &str, env: &ScrubbedEnv) -> Option<String> {
    let range = format!("{base}...HEAD");
    if let Some(d) = run_git_diff(root, env, &range)
        && !d.trim().is_empty()
    {
        return Some(d);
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
        desc.contains(&eq.mutant) || replacement.contains(&eq.mutant) || eq.mutant.contains(replacement)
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
            let t = added.trim();
            return !t.is_empty() && !t.starts_with("//");
        }
        false
    })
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
