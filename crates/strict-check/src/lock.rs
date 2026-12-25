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
use crate::output::{Finding, Report, Severity};
use crate::review;

#[must_use]
pub fn run_lock(root: &Path) -> Report {
    let start = Instant::now();
    let expected_toolchain = load_toolchain_channel(root);
    let scrubbed = env_scrub::scrub_current_env(expected_toolchain.as_deref());
    let mut findings = scrubbed.findings.clone();

    let (protected_files, test_files, scenario_ids) =
        match collect_lock_inputs(root, &mut findings) {
            Some(inputs) => inputs,
            None => return finish_lock_report(findings, start),
        };

    let Some(review_rel) = validate_lock_review(root, &test_files, &scenario_ids, &mut findings)
    else {
        return finish_lock_report(findings, start);
    };

    let test_names = match nextest::list_tests(root, &scrubbed) {
        Ok(names) => names,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-NAMES",
                format!("{err}"),
                "ensure tests compile cleanly and cargo-nextest is installed",
            ));
            return finish_lock_report(findings, start);
        }
    };

    if test_names.is_empty() {
        findings.push(Finding::error(
            "SR-T-NAMES",
            "no tests found by `cargo nextest list`",
            "write locked tests for every scenario in spec/behaviour.md before locking",
        ));
    }

    findings.extend(check_scenario_coverage(&scenario_ids, &test_names));
    let has_errors = findings
        .iter()
        .any(|finding| matches!(finding.severity, Severity::Error));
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
        write_lock_file(root, &lock, &mut findings);
    }

    finish_lock_report(findings, start)
}

fn finish_lock_report(findings: Vec<Finding>, start: Instant) -> Report {
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Report::from_findings("lock", findings, duration_ms)
}

type LockInputs = (
    BTreeMap<String, String>,
    BTreeMap<String, String>,
    Vec<String>,
);

fn collect_lock_inputs(root: &Path, findings: &mut Vec<Finding>) -> Option<LockInputs> {
    let config = match load_config(root) {
        Ok(loaded) => loaded,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-T-LOCK-CHANGED",
                    format!("{err}"),
                    "ensure strict-rust.toml exists and is valid TOML",
                )
                .with_file("strict-rust.toml"),
            );
            return None;
        }
    };

    let scenario_ids = match review::parse_spec_scenarios(root) {
        Ok(ids) => ids,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-T-SCENARIOS",
                    format!("{err}"),
                    "create spec/behaviour.md with `## SR-001: ...` scenario headings",
                )
                .with_file("spec/behaviour.md"),
            );
            return None;
        }
    };

    let protected_files = match collect_protected_files(root, &config.paths.protected) {
        Ok(files) => files,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-T-HASH",
                    format!("failed to hash protected files: {err}"),
                    "check [paths].protected globs and file permissions",
                )
                .with_file("strict-rust.toml"),
            );
            return None;
        }
    };

    let test_files = match filter_test_files(&protected_files) {
        Ok(files) => files,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-HASH",
                format!("failed to filter test files: {err}"),
                "check protected file paths",
            ));
            return None;
        }
    };

    Some((protected_files, test_files, scenario_ids))
}

fn validate_lock_review(
    root: &Path,
    test_files: &BTreeMap<String, String>,
    scenario_ids: &[String],
    findings: &mut Vec<Finding>,
) -> Option<String> {
    let (review_rel, review_doc) = match review::find_latest_review(root) {
        Ok(Some(found)) => found,
        Ok(None) => {
            findings.push(
                Finding::error(
                    "SR-T-LOCK-CHANGED",
                    "no review JSON found in review/; cannot lock without a passing test review",
                    "run a fresh test-reviewer session to write review/<id>.json before running `strict-check lock`",
                )
                .with_file("review"),
            );
            return None;
        }
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-T-LOCK-CHANGED",
                    format!("failed to load latest review: {err}"),
                    "fix JSON syntax in the latest review/<id>.json file",
                )
                .with_file("review"),
            );
            return None;
        }
    };

    for msg in review::validate_review(root, &review_doc, test_files, scenario_ids) {
        findings.push(
            Finding::error(
                "SR-T-LOCK-CHANGED",
                msg,
                "run a fresh test-reviewer session to produce a passing review matching current test hashes",
            )
            .with_file(review_rel.clone()),
        );
    }

    Some(review_rel)
}

fn write_lock_file(root: &Path, lock: &LockFile, findings: &mut Vec<Finding>) {
    let serialized = match toml::to_string_pretty(lock) {
        Ok(text) => text,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-T-HASH",
                    format!("failed to serialize strict-rust.lock: {err}"),
                    "report this internal serialization error",
                )
                .with_file("strict-rust.lock"),
            );
            return;
        }
    };

    let lock_path = root.join("strict-rust.lock");
    if let Err(err) = fs::write(&lock_path, serialized) {
        findings.push(
            Finding::error(
                "SR-T-HASH",
                format!("failed to write strict-rust.lock: {err}"),
                "check write permissions on strict-rust.lock",
            )
            .with_file("strict-rust.lock"),
        );
    }
}

pub fn collect_protected_files(
    root: &Path,
    protected_globs: &[String],
) -> Result<BTreeMap<String, String>, StrictCheckError> {
    let globset = build_globset(protected_globs)?;
    let mut files = BTreeMap::new();

    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != "target" && name != ".tools"
        });

    for entry_result in walker {
        let Ok(entry) = entry_result else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(rel) = normalize_rel_path(root, entry.path()) else {
            continue;
        };
        if rel == "strict-rust.lock" || !globset.is_match(&rel) {
            continue;
        }
        let hash = sha256_file_normalized(entry.path())?;
        files.insert(rel, hash);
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

#[must_use]
pub fn check_scenario_coverage(scenario_ids: &[String], test_names: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    if scenario_ids.is_empty() {
        findings.push(
            Finding::error(
                "SR-T-SCENARIOS",
                "no scenario headings (`## SR-NNN: ...`) found in spec/behaviour.md",
                "add at least one Given/When/Then scenario heading starting with `## SR-001:`",
            )
            .with_file("spec/behaviour.md"),
        );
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
            findings.push(
                Finding::error(
                    "SR-T-SCENARIOS",
                    format!("scenario `{id}` is not covered by any locked test containing `{needle}`"),
                    "add a locked test whose name includes the lowercased scenario ID",
                )
                .with_file("spec/behaviour.md"),
            );
        }
    }

    for test_name in test_names {
        let lower = test_name.to_ascii_lowercase();
        let names_scenario = needles.iter().any(|(_, needle)| lower.contains(needle));
        if !names_scenario {
            findings.push(Finding::error(
                "SR-T-SCENARIOS",
                format!("locked test `{test_name}` does not name any scenario ID from spec/behaviour.md"),
                "rename the test to include the scenario ID (e.g. `sr_001_...`)",
            ));
        }
    }

    findings
}

#[must_use]
pub fn scenario_needle(scenario_id: &str) -> String {
    scenario_id.to_ascii_lowercase().replace('-', "_")
}
