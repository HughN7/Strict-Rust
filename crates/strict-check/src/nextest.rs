use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde::Deserialize;

use crate::StrictCheckError;
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;

#[derive(Debug, Deserialize)]
struct NextestList {
    #[serde(rename = "rust-suites", default)]
    rust_suites: BTreeMap<String, NextestSuite>,
}

#[derive(Debug, Deserialize)]
struct NextestSuite {
    #[serde(rename = "binary-name")]
    binary_name: String,
    #[serde(default)]
    testcases: BTreeMap<String, NextestTestCase>,
}

#[derive(Debug, Deserialize)]
struct NextestTestCase {
    #[serde(default)]
    ignored: bool,
}

pub fn list_tests(root: &Path, env: &ScrubbedEnv) -> Result<Vec<String>, StrictCheckError> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["nextest", "list", "--workspace", "--all-features", "--message-format", "json"]);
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

    let mut names = BTreeSet::new();
    for suite in parsed.rust_suites.into_values() {
        let binary_name = suite.binary_name;
        let active = suite
            .testcases
            .into_iter()
            .filter(|(_, meta)| !meta.ignored)
            .map(|(case_name, _)| format!("{binary_name}::{case_name}"));
        names.extend(active);
    }

    Ok(names.into_iter().collect())
}

pub fn run_nextest(root: &Path, env: &ScrubbedEnv) -> Vec<Finding> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["nextest", "run", "--workspace", "--all-features"]);
    env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            return vec![Finding::error(
                "SR-T-FAIL",
                format!("failed to invoke cargo nextest: {err}"),
                "install cargo-nextest: cargo install --locked cargo-nextest",
            )];
        }
    };

    if output.status.success() {
        return Vec::new();
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = format!("{stdout}\n{stderr}");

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
        if trimmed.contains("FAIL [") {
            findings.push(Finding::error(
                "SR-T-FAIL",
                format!("test failed: {trimmed}"),
                "fix the implementation so the failing test passes (do not edit locked tests)",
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
