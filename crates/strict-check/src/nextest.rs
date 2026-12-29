use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde::Deserialize;

use crate::StrictCheckError;
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;

#[derive(Debug, Clone)]
pub struct NextestListResult {
    pub active: Vec<String>,
    pub ignored: Vec<String>,
    pub filtered_out: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct NextestRunResult {
    pub findings: Vec<Finding>,
    pub passed: usize,
}

#[derive(Debug, Deserialize)]
struct NextestList {
    #[serde(rename = "rust-suites", default)]
    rust_suites: BTreeMap<String, NextestSuite>,
}

#[derive(Debug, Deserialize)]
struct NextestSuite {
    #[serde(default)]
    testcases: BTreeMap<String, NextestTestCase>,
}

#[derive(Debug, Deserialize)]
struct NextestTestCase {
    #[serde(default)]
    ignored: bool,
    #[serde(rename = "filter-match", default)]
    filter_match: Option<FilterMatch>,
}

#[derive(Debug, Deserialize)]
struct FilterMatch {
    status: String,
}

pub fn list_tests(root: &Path, env: &ScrubbedEnv) -> Result<NextestListResult, StrictCheckError> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args([
        "nextest",
        "list",
        "--workspace",
        "--all-features",
        "--ignore-default-filter",
        "--message-format",
        "json",
    ]);
    env.apply_to_command(&mut cmd);

    let output = cmd.output().map_err(|err| {
        StrictCheckError::Config(format!("failed to invoke cargo nextest list: {err}"))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("no such command: `nextest`") || stderr.contains("no such subcommand") {
            return Err(StrictCheckError::Config(String::from(
                "cargo-nextest is not installed or not on PATH",
            )));
        }
        let snippet: String = stderr.trim().chars().take(500).collect();
        return Err(StrictCheckError::Config(format!(
            "cargo nextest list failed: {snippet}"
        )));
    }

    let parsed: NextestList = serde_json::from_slice(&output.stdout).map_err(|err| {
        StrictCheckError::Config(format!("failed to parse cargo nextest list JSON: {err}"))
    })?;

    Ok(partition_nextest_suites(parsed))
}

struct PartitionedTests {
    active: BTreeSet<String>,
    ignored: BTreeSet<String>,
    filtered_out: BTreeSet<String>,
}

fn partition_nextest_suites(parsed: NextestList) -> NextestListResult {
    let mut out = PartitionedTests {
        active: BTreeSet::new(),
        ignored: BTreeSet::new(),
        filtered_out: BTreeSet::new(),
    };
    for (binary_id, suite) in parsed.rust_suites {
        insert_suite_cases(&binary_id, suite, &mut out);
    }
    NextestListResult {
        active: out.active.into_iter().collect(),
        ignored: out.ignored.into_iter().collect(),
        filtered_out: out.filtered_out.into_iter().collect(),
    }
}

fn insert_suite_cases(binary_id: &str, suite: NextestSuite, out: &mut PartitionedTests) {
    for (case_name, meta) in suite.testcases {
        let full_name = format!("{binary_id}::{case_name}");
        let is_filtered = meta
            .filter_match
            .as_ref()
            .is_some_and(|fm| fm.status != "matches");
        if meta.ignored {
            out.ignored.insert(full_name);
        } else if is_filtered {
            out.filtered_out.insert(full_name);
        } else {
            out.active.insert(full_name);
        }
    }
}

pub fn run_nextest(root: &Path, env: &ScrubbedEnv) -> NextestRunResult {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args([
        "nextest",
        "run",
        "--workspace",
        "--all-features",
        "--no-fail-fast",
        "--ignore-default-filter",
    ]);
    env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            return NextestRunResult {
                findings: vec![Finding::error(
                    "SR-T-FAIL",
                    format!("failed to invoke cargo nextest: {err}"),
                    "install cargo-nextest: cargo install --locked cargo-nextest",
                )],
                passed: 0,
            };
        }
    };

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = format!("{stdout}\n{stderr}");
    let passed = parse_nextest_summary_passed(&combined);

    if output.status.success() {
        return NextestRunResult {
            findings: Vec::new(),
            passed,
        };
    }

    let findings = collect_nextest_failure_findings(&stderr, &combined);
    NextestRunResult { findings, passed }
}

fn collect_nextest_failure_findings(stderr: &str, combined: &str) -> Vec<Finding> {
    if stderr.contains("no such command: `nextest`") || stderr.contains("no such subcommand") {
        return vec![Finding::error(
            "SR-T-FAIL",
            "cargo-nextest is not installed or not on PATH",
            "install cargo-nextest: cargo install --locked cargo-nextest",
        )];
    }

    let mut findings = Vec::new();
    for line in combined.lines() {
        let trimmed = line.trim();
        if is_nextest_failure_line(trimmed) {
            findings.push(Finding::error(
                "SR-T-FAIL",
                format!("test failed: {trimmed}"),
                "fix the implementation so the failing test passes (or update tests in a reviewed PR)",
            ));
        }
    }

    if findings.is_empty() {
        let snippet: String = combined.trim().chars().take(500).collect();
        findings.push(Finding::error(
            "SR-T-FAIL",
            format!("cargo nextest failed: {snippet}"),
            "fix the failing tests or inspect nextest output",
        ));
    }
    findings
}

fn is_nextest_failure_line(trimmed: &str) -> bool {
    trimmed.starts_with("FAIL [")
        || trimmed.starts_with("TIMEOUT [")
        || trimmed.starts_with("ABORT [")
        || trimmed.starts_with("LEAK [")
}

fn parse_nextest_summary_passed(output: &str) -> usize {
    let Some(summary_line) = output
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with("Summary ["))
    else {
        return 0;
    };
    let Some((_, stats)) = summary_line.split_once(':') else {
        return 0;
    };
    for part in stats.split(',') {
        let mut tokens = part.split_whitespace();
        if let (Some(count_str), Some("passed")) = (tokens.next(), tokens.next())
            && let Ok(count) = count_str.parse::<usize>()
        {
            return count;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nextest_summary_passed_and_failure_statuses() {
        assert_eq!(
            parse_nextest_summary_passed("Summary [   0.056s] 10 tests run: 10 passed, 0 skipped"),
            10
        );
        assert_eq!(
            parse_nextest_summary_passed("Summary [   0.120s] 10 tests run: 8 passed, 2 failed, 0 skipped"),
            8
        );
        assert_eq!(parse_nextest_summary_passed("compile error"), 0);

        assert!(is_nextest_failure_line("FAIL [   0.002s] app_core sr_001_bad"));
        assert!(is_nextest_failure_line("TIMEOUT [  60.000s] app_core sr_001_hang"));
        assert!(is_nextest_failure_line("ABORT [   0.001s] app_core sr_001_abort"));
        assert!(is_nextest_failure_line("LEAK [   0.001s] app_core sr_001_leak"));
        assert!(!is_nextest_failure_line("stdout: FAIL [fake] inside log message"));
    }
}
