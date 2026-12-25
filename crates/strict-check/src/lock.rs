use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

use globset::{Glob, GlobSet, GlobSetBuilder};
use walkdir::WalkDir;

use crate::StrictCheckError;
use crate::config::{
    LockFile, LockedScenarios, LockedTests, load_config, load_toolchain_channel,
    normalize_rel_path, sha256_file_normalized, utc_iso8601_now,
};
use crate::env_scrub;
use crate::nextest;
use crate::output::{Finding, Report};
use crate::review;

pub fn build_globset(patterns: &[String]) -> Result<GlobSet, StrictCheckError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat).map_err(|err| {
            StrictCheckError::Config(format!("invalid glob pattern `{pat}`: {err}"))
        })?;
        let _ = builder.add(glob);
    }
    builder
        .build()
        .map_err(|err| StrictCheckError::Config(format!("failed to compile globset: {err}")))
}

pub fn collect_protected_files(
    root: &Path,
    protected_globs: &[String],
) -> Result<BTreeMap<String, String>, StrictCheckError> {
    let globset = build_globset(protected_globs)?;
    let mut files = BTreeMap::new();

    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != "target" && name != ".tools"
        })
    {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(rel) = normalize_rel_path(root, entry.path()) else {
            continue;
        };
        if rel == "strict-rust.lock" {
            continue;
        }
        if globset.is_match(&rel) {
            let hash = sha256_file_normalized(entry.path())?;
            files.insert(rel, hash);
        }
    }

    Ok(files)
}

pub fn filter_test_files(
    protected_files: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, StrictCheckError> {
    let patterns = [
        String::from("crates/*/tests/**"),
        String::from("crates/*/src/**/tests.rs"),
    ];
    let test_globs = build_globset(&patterns)?;
    let mut out = BTreeMap::new();
    for (path, hash) in protected_files {
        if test_globs.is_match(path) {
            out.insert(path.clone(), hash.clone());
        }
    }
    Ok(out)
}

#[must_use]
pub fn scenario_needle(scenario_id: &str) -> String {
    scenario_id.to_ascii_lowercase().replace('-', "_")
}

#[must_use]
pub fn check_scenario_coverage(scenario_ids: &[String], test_names: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    if scenario_ids.is_empty() {
        findings.push(Finding::error(
            "SR-T-SCENARIOS",
            Some(String::from("spec/behaviour.md")),
            None,
            None,
            "no scenario headings (`## SR-NNN: ...`) found in spec/behaviour.md",
            "add at least one Given/When/Then scenario heading starting with `## SR-001:`",
        ));
        return findings;
    }

    let needles: Vec<(&str, String)> = scenario_ids
        .iter()
        .map(|id| (id.as_str(), scenario_needle(id)))
        .collect();

    for (id, needle) in &needles {
        let covered = test_names
            .iter()
            .any(|name| name.to_ascii_lowercase().contains(needle));
        if !covered {
            findings.push(Finding::error(
                "SR-T-SCENARIOS",
                Some(String::from("spec/behaviour.md")),
                None,
                None,
                format!("scenario `{id}` is not covered by any locked test containing `{needle}`"),
                "add a locked test whose name includes the lowercased scenario ID",
            ));
        }
    }

    for test_name in test_names {
        let lower = test_name.to_ascii_lowercase();
        let names_scenario = needles.iter().any(|(_, needle)| lower.contains(needle));
        if !names_scenario {
            findings.push(Finding::error(
                "SR-T-SCENARIOS",
                None,
                None,
                None,
                format!("locked test `{test_name}` does not name any scenario ID from spec/behaviour.md"),
                "rename the test to include the scenario ID (e.g. `sr_001_...`)",
            ));
        }
    }

    findings
}

#[must_use]
pub fn run_lock(root: &Path) -> Report {
    let start = Instant::now();
    let expected_toolchain = load_toolchain_channel(root);
    let scrubbed = env_scrub::scrub_current_env(expected_toolchain.as_deref());
    let mut findings = scrubbed.findings.clone();

    let config = match load_config(root) {
        Ok(c) => c,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-LOCK-CHANGED",
                Some(String::from("strict-rust.toml")),
                None,
                None,
                format!("{err}"),
                "ensure strict-rust.toml exists and is valid TOML",
            ));
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Report::from_findings("lock", findings, duration_ms);
        }
    };

    let scenario_ids = match review::parse_spec_scenarios(root) {
        Ok(ids) => ids,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-SCENARIOS",
                Some(String::from("spec/behaviour.md")),
                None,
                None,
                format!("{err}"),
                "create spec/behaviour.md with `## SR-001: ...` scenario headings",
            ));
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Report::from_findings("lock", findings, duration_ms);
        }
    };

    let protected_files = match collect_protected_files(root, &config.paths.protected) {
        Ok(f) => f,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-HASH",
                Some(String::from("strict-rust.toml")),
                None,
                None,
                format!("failed to hash protected files: {err}"),
                "check [paths].protected globs and file permissions",
            ));
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Report::from_findings("lock", findings, duration_ms);
        }
    };

    let test_files = match filter_test_files(&protected_files) {
        Ok(t) => t,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-HASH",
                None,
                None,
                None,
                format!("failed to filter test files: {err}"),
                "check protected file paths",
            ));
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Report::from_findings("lock", findings, duration_ms);
        }
    };

    let latest_review = match review::find_latest_review(root) {
        Ok(Some(r)) => r,
        Ok(None) => {
            findings.push(Finding::error(
                "SR-T-LOCK-CHANGED",
                Some(String::from("review")),
                None,
                None,
                "no review JSON found in review/; cannot lock without a passing test review",
                "run a fresh test-reviewer session to write review/<id>.json before running `strict-check lock`",
            ));
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Report::from_findings("lock", findings, duration_ms);
        }
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-LOCK-CHANGED",
                Some(String::from("review")),
                None,
                None,
                format!("failed to load latest review: {err}"),
                "fix JSON syntax in the latest review/<id>.json file",
            ));
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Report::from_findings("lock", findings, duration_ms);
        }
    };

    let (review_rel, review_doc) = latest_review;
    let review_errors = review::validate_review(root, &review_doc, &test_files, &scenario_ids);
    for msg in review_errors {
        findings.push(Finding::error(
            "SR-T-LOCK-CHANGED",
            Some(review_rel.clone()),
            None,
            None,
            msg,
            "run a fresh test-reviewer session to produce a passing review matching current test hashes",
        ));
    }

    let test_names = match nextest::list_tests(root, &scrubbed) {
        Ok(names) => names,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-NAMES",
                None,
                None,
                None,
                format!("{err}"),
                "ensure tests compile cleanly and cargo-nextest is installed",
            ));
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Report::from_findings("lock", findings, duration_ms);
        }
    };

    if test_names.is_empty() {
        findings.push(Finding::error(
            "SR-T-NAMES",
            None,
            None,
            None,
            "no tests found by `cargo nextest list`",
            "write locked tests for every scenario in spec/behaviour.md before locking",
        ));
    }

    findings.extend(check_scenario_coverage(&scenario_ids, &test_names));

    let has_errors = findings
        .iter()
        .any(|f| matches!(f.severity, crate::output::Severity::Error));
    if !has_errors {
        let lock = LockFile {
            schema: 1,
            strict_check_version: String::from(env!("CARGO_PKG_VERSION")),
            locked_at: utc_iso8601_now(),
            review: review_rel,
            files: protected_files,
            tests: LockedTests { names: test_names },
            scenarios: LockedScenarios { ids: scenario_ids },
        };
        match toml::to_string_pretty(&lock) {
            Ok(serialized) => {
                let lock_path = root.join("strict-rust.lock");
                if let Err(err) = fs::write(&lock_path, serialized) {
                    findings.push(Finding::error(
                        "SR-T-HASH",
                        Some(String::from("strict-rust.lock")),
                        None,
                        None,
                        format!("failed to write strict-rust.lock: {err}"),
                        "check write permissions on strict-rust.lock",
                    ));
                }
            }
            Err(err) => {
                findings.push(Finding::error(
                    "SR-T-HASH",
                    Some(String::from("strict-rust.lock")),
                    None,
                    None,
                    format!("failed to serialize strict-rust.lock: {err}"),
                    "report this internal serialization error",
                ));
            }
        }
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Report::from_findings("lock", findings, duration_ms)
}
