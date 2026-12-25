use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::StrictCheckError;
use crate::config::sha256_file_normalized;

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
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("## ") else {
            continue;
        };
        let token = rest
            .split(|ch: char| ch == ':' || ch.is_whitespace())
            .next()
            .unwrap_or("");
        if is_scenario_id(token) {
            ids.insert(token.to_owned());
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
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if file_name.ends_with(".json") {
            names.push(file_name.to_owned());
        }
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
    if rel_path.is_empty()
        || rel_path.contains('\\')
        || rel_path.contains("..")
        || !rel_path.starts_with("review/")
        || !rel_path.ends_with(".json")
    {
        return Err(StrictCheckError::Config(format!(
            "invalid review path `{rel_path}` (must be review/<id>.json)"
        )));
    }
    let path = root.join(rel_path);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenario_id_format() {
        assert!(is_scenario_id("SR-001"));
        assert!(is_scenario_id("SR-42"));
        assert!(!is_scenario_id("SR-"));
        assert!(!is_scenario_id("SR-abc"));
        assert!(!is_scenario_id("001"));
    }
}
