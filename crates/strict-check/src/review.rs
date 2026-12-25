use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::StrictCheckError;
use crate::config::sha256_file_normalized;
use crate::lock;
use crate::spec_lint::FenceState;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReviewFile {
    pub schema: u32,
    pub verdict: String,
    pub reviewer: ReviewerMeta,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub scenarios: Vec<ReviewScenario>,
    #[serde(default)]
    pub problems: Vec<serde_json::Value>,
    #[serde(default)]
    pub equivalent_mutants: Vec<EquivalentMutant>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReviewerMeta {
    pub tool: String,
    pub model: String,
    pub fresh_session: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReviewScenario {
    pub id: String,
    #[serde(default)]
    pub tests: Vec<String>,
    pub ok: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EquivalentMutant {
    pub mutant: String,
    pub reason: String,
}

pub fn parse_spec_scenarios(root: &Path) -> Result<Vec<String>, StrictCheckError> {
    let path = root.join("spec").join("behaviour.md");
    let content = fs::read_to_string(&path).map_err(|err| {
        StrictCheckError::Config(format!("failed to read spec/behaviour.md: {err}"))
    })?;

    let mut ids = BTreeSet::new();
    let mut fence = FenceState::default();
    for line in content.lines() {
        if fence.advance(line) {
            continue;
        }
        let Some(rest) = line.strip_prefix("## ") else {
            continue;
        };
        let token = rest
            .split(|ch: char| ch == ':' || ch.is_whitespace())
            .next()
            .unwrap_or("");
        if is_scenario_id(token) && !ids.insert(token.to_owned()) {
            return Err(StrictCheckError::Config(format!(
                "duplicate scenario heading `{token}` in spec/behaviour.md"
            )));
        }
    }

    Ok(ids.into_iter().collect())
}

#[must_use]
pub fn is_scenario_id(token: &str) -> bool {
    let Some(digits) = token.strip_prefix("SR-") else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

pub fn find_latest_review(root: &Path) -> Result<Option<(String, ReviewFile)>, StrictCheckError> {
    let review_dir = root.join("review");
    if !review_dir.is_dir() {
        return Ok(None);
    }

    let mut names = Vec::new();
    for entry in fs::read_dir(&review_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if file_name.starts_with("spec-") || !file_name.ends_with(".json") {
            continue;
        }
        if file_type.is_symlink() {
            return Err(StrictCheckError::Config(format!(
                "symlink `{}` is not allowed in review/",
                path.display()
            )));
        }
        if !file_type.is_file() {
            continue;
        }
        names.push(file_name.to_owned());
    }

    names.sort();
    let Some(latest) = names.pop() else {
        return Ok(None);
    };
    let rel_path = format!("review/{latest}");
    let review = load_review(root, &rel_path)?;
    Ok(Some((rel_path, review)))
}

pub fn load_review(root: &Path, rel_path: &str) -> Result<ReviewFile, StrictCheckError> {
    let is_valid_rel = rel_path
        .strip_prefix("review/")
        .is_some_and(|rest| {
            !rest.is_empty()
                && !rest.contains('/')
                && !rest.starts_with("spec-")
                && rest.ends_with(".json")
        });
    if rel_path.contains('\\') || rel_path.contains("..") || !is_valid_rel {
        return Err(StrictCheckError::Config(format!(
            "invalid test review path `{rel_path}` (must be single-segment review/<non-spec-id>.json)"
        )));
    }
    let path = root.join(rel_path);
    let meta = fs::symlink_metadata(&path).map_err(|err| {
        StrictCheckError::Config(format!("failed to read review `{rel_path}`: {err}"))
    })?;
    if meta.file_type().is_symlink() {
        return Err(StrictCheckError::Config(format!(
            "review `{rel_path}` cannot be a symlink"
        )));
    }
    let content = fs::read_to_string(&path).map_err(|err| {
        StrictCheckError::Config(format!("failed to read review `{rel_path}`: {err}"))
    })?;
    serde_json::from_str(&content).map_err(|err| {
        StrictCheckError::Config(format!("failed to parse review `{rel_path}`: {err}"))
    })
}

#[must_use]
pub fn validate_review(
    root: &Path,
    review: &ReviewFile,
    expected_test_files: &BTreeMap<String, String>,
    scenario_ids: &[String],
) -> Vec<String> {
    let mut errors = Vec::new();
    validate_review_metadata(review, &mut errors);
    validate_review_files(root, review, expected_test_files, &mut errors);
    validate_review_scenarios(review, scenario_ids, &mut errors);
    errors
}

fn validate_review_metadata(review: &ReviewFile, errors: &mut Vec<String>) {
    if review.schema != 1 {
        errors.push(format!("review schema must be 1, got {}", review.schema));
    }
    if review.verdict != "pass" {
        errors.push(format!(
            "review verdict must be \"pass\", got \"{}\"",
            review.verdict
        ));
    }
    if !review.reviewer.fresh_session {
        errors.push(String::from(
            "review must be produced in a fresh session (reviewer.fresh_session = true)",
        ));
    }
    if !review.problems.is_empty() {
        errors.push(format!(
            "review lists {} unresolved problem(s)",
            review.problems.len()
        ));
    }
}

fn validate_review_files(
    root: &Path,
    review: &ReviewFile,
    expected_test_files: &BTreeMap<String, String>,
    errors: &mut Vec<String>,
) {
    for (rel_path, review_hash) in &review.files {
        if rel_path.contains('\\') || rel_path.contains("..") || rel_path.starts_with('/') {
            errors.push(format!("review contains invalid file path `{rel_path}`"));
            continue;
        }
        let target = root.join(rel_path);
        match sha256_file_normalized(&target) {
            Ok(disk_hash) if disk_hash == *review_hash => {}
            Ok(_) => {
                errors.push(format!(
                    "review hash for `{rel_path}` does not match current file contents"
                ));
            }
            Err(_) => {
                errors.push(format!(
                    "file `{rel_path}` referenced by review is missing or unreadable"
                ));
            }
        }
    }

    for (test_file, disk_hash) in expected_test_files {
        match review.files.get(test_file) {
            Some(rev_hash) if rev_hash == disk_hash => {}
            Some(_) => {
                errors.push(format!(
                    "review hash for test file `{test_file}` does not match disk hash"
                ));
            }
            None => {
                errors.push(format!(
                    "test file `{test_file}` is missing from review.files"
                ));
            }
        }
    }
}

fn validate_review_scenarios(
    review: &ReviewFile,
    scenario_ids: &[String],
    errors: &mut Vec<String>,
) {
    let mut seen_ids = BTreeSet::new();
    for scenario in &review.scenarios {
        if !seen_ids.insert(scenario.id.as_str()) {
            errors.push(format!(
                "duplicate scenario `{}` in review.scenarios",
                scenario.id
            ));
        }
        validate_scenario_tests(scenario, errors);
    }

    for scenario_id in scenario_ids {
        let matching = review
            .scenarios
            .iter()
            .find(|scenario| scenario.id == *scenario_id);
        match matching {
            Some(scenario) if scenario.ok && !scenario.tests.is_empty() => {}
            Some(scenario) if !scenario.ok => {
                errors.push(format!(
                    "scenario `{scenario_id}` is marked ok=false in review"
                ));
            }
            Some(_) => {
                errors.push(format!(
                    "scenario `{scenario_id}` lists no tests in review"
                ));
            }
            None => {
                errors.push(format!(
                    "scenario `{scenario_id}` is missing from review.scenarios"
                ));
            }
        }
    }
}

fn validate_scenario_tests(scenario: &ReviewScenario, errors: &mut Vec<String>) {
    let needle = lock::scenario_needle(&scenario.id);
    for test_name in &scenario.tests {
        if test_name.trim().is_empty() || !lock::scenario_matches_test(&scenario.id, test_name) {
            errors.push(format!(
                "review scenario `{}` lists test `{test_name}` which does not match `{needle}`",
                scenario.id
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn scenario_id_format() {
        assert!(is_scenario_id("SR-001"));
        assert!(is_scenario_id("SR-42"));
        assert!(!is_scenario_id("SR-"));
        assert!(!is_scenario_id("SR-abc"));
        assert!(!is_scenario_id("001"));
    }

    #[test]
    fn parse_spec_scenarios_rejects_duplicates() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        if fs::create_dir_all(tmp.path().join("spec")).is_err() {
            return;
        }
        if fs::write(
            tmp.path().join("spec/behaviour.md"),
            "## SR-001: First\n## SR-001: Duplicate\n",
        )
        .is_err()
        {
            return;
        }
        let res = parse_spec_scenarios(tmp.path());
        assert!(res.is_err());
    }

    #[test]
    fn validate_review_scenarios_rejects_duplicates_and_mismatched_tests() {
        let review = ReviewFile {
            schema: 1,
            verdict: String::from("pass"),
            reviewer: ReviewerMeta {
                tool: String::from("claude"),
                model: String::from("m"),
                fresh_session: true,
            },
            files: BTreeMap::new(),
            scenarios: vec![
                ReviewScenario {
                    id: String::from("SR-001"),
                    tests: vec![String::from("behaviour::sr_0010_wrong")],
                    ok: true,
                },
                ReviewScenario {
                    id: String::from("SR-001"),
                    tests: vec![String::from("behaviour::sr_001_ok")],
                    ok: true,
                },
            ],
            problems: Vec::new(),
            equivalent_mutants: Vec::new(),
        };
        let mut errors = Vec::new();
        validate_review_scenarios(&review, &[String::from("SR-001")], &mut errors);
        assert!(errors.iter().any(|msg| msg.contains("duplicate scenario")));
        assert!(errors.iter().any(|msg| msg.contains("does not match")));
    }
}
