use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::StrictCheckError;
use crate::config::sha256_file_normalized;
use crate::lock::ensure_no_symlink_components;
use crate::output::Finding;
use crate::review::{parse_review_sort_key, select_unique_latest_review};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SpecReviewFile {
    pub schema: u32,
    pub kind: String,
    pub verdict: String,
    pub reviewer: SpecReviewerMeta,
    pub spec_file: String,
    pub spec_hash: String,
    #[serde(default)]
    pub scenarios: Vec<SpecReviewScenario>,
    #[serde(default)]
    pub problems: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SpecReviewerMeta {
    pub tool: String,
    pub model: String,
    pub fresh_session: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SpecReviewScenario {
    pub id: String,
    pub ok: bool,
    #[serde(default)]
    pub notes: String,
}

#[must_use]
pub fn check_spec_review(
    root: &Path,
    require_review: bool,
    scenario_ids: &[String],
    warn_when_missing: bool,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    match find_latest_spec_review(root) {
        Ok(Some((rel_path, doc))) => {
            for msg in validate_spec_review(root, &doc, scenario_ids) {
                findings.push(
                    Finding::error(
                        "SR-SPEC-REVIEW",
                        msg,
                        "run a fresh `spec-reviewer` session to produce a passing `review/spec-<id>.json` matching current `spec/behaviour.md`",
                    )
                    .with_file(rel_path.clone()),
                );
            }
        }
        Ok(None) => {
            if require_review {
                findings.push(
                    Finding::error(
                        "SR-SPEC-REVIEW",
                        "no spec review JSON (`review/spec-*.json`) found, and spec review is required",
                        "run a fresh `spec-reviewer` session to write `review/spec-<id>.json`",
                    )
                    .with_file("review"),
                );
            } else if warn_when_missing {
                findings.push(
                    Finding::warn(
                        "SR-SPEC-REVIEW",
                        "no spec review JSON (`review/spec-*.json`) found (optional on standard tier)",
                        "run a fresh `spec-reviewer` session to review `spec/behaviour.md` before locking",
                    )
                    .with_file("review"),
                );
            }
        }
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-SPEC-REVIEW",
                    format!("failed to load spec review: {err}"),
                    "fix or regenerate `review/spec-<id>.json` without symlinks",
                )
                .with_file("review"),
            );
        }
    }
    findings
}

pub fn find_latest_spec_review(
    root: &Path,
) -> Result<Option<(String, SpecReviewFile)>, StrictCheckError> {
    ensure_no_symlink_components(root, "review")?;
    let review_dir = root.join("review");
    if !review_dir.is_dir() {
        return Ok(None);
    }

    let mut keyed = Vec::new();
    for entry in fs::read_dir(&review_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let lower = file_name.to_ascii_lowercase();
        if !lower.starts_with("spec-") || !lower.ends_with(".json") {
            continue;
        }
        if file_type.is_symlink() {
            return Err(StrictCheckError::Config(format!(
                "symlink `{}` is not allowed for spec review",
                path.display()
            )));
        }
        if !file_type.is_file() {
            continue;
        }
        let sort_key = parse_review_sort_key(file_name, true)?;
        keyed.push((sort_key, file_name.to_owned()));
    }

    let Some(latest) = select_unique_latest_review(keyed, "review/spec-*.json")? else {
        return Ok(None);
    };
    let rel_path = format!("review/{latest}");
    let doc = load_spec_review(root, &rel_path)?;
    Ok(Some((rel_path, doc)))
}

pub fn load_spec_review(root: &Path, rel_path: &str) -> Result<SpecReviewFile, StrictCheckError> {
    let lower = rel_path.to_ascii_lowercase();
    let is_valid_rel = lower
        .strip_prefix("review/")
        .is_some_and(|rest| !rest.contains('/') && rest.starts_with("spec-") && rest.ends_with(".json"));
    if rel_path.contains('\\') || rel_path.contains("..") || !is_valid_rel {
        return Err(StrictCheckError::Config(format!(
            "invalid spec review path `{rel_path}` (must be single-segment review/spec-<id>.json)"
        )));
    }
    ensure_no_symlink_components(root, rel_path)?;
    let path = root.join(rel_path);
    let content = fs::read_to_string(&path).map_err(|err| {
        StrictCheckError::Config(format!("failed to read spec review `{rel_path}`: {err}"))
    })?;
    serde_json::from_str(&content).map_err(|err| {
        StrictCheckError::Config(format!("failed to parse spec review `{rel_path}`: {err}"))
    })
}

#[must_use]
pub fn validate_spec_review(
    root: &Path,
    review: &SpecReviewFile,
    scenario_ids: &[String],
) -> Vec<String> {
    let mut errors = Vec::new();
    validate_spec_review_metadata(review, &mut errors);
    validate_spec_review_hash(root, review, &mut errors);
    validate_spec_review_scenarios(review, scenario_ids, &mut errors);
    errors
}

fn validate_spec_review_metadata(review: &SpecReviewFile, errors: &mut Vec<String>) {
    if review.schema != 1 {
        errors.push(format!(
            "spec review schema must be 1, got {}",
            review.schema
        ));
    }
    if review.kind != "spec" {
        errors.push(format!(
            "spec review kind must be \"spec\", got \"{}\"",
            review.kind
        ));
    }
    if review.verdict != "pass" {
        errors.push(format!(
            "spec review verdict must be \"pass\", got \"{}\"",
            review.verdict
        ));
    }
    if review.reviewer.tool.trim().is_empty() {
        errors.push(String::from("spec review reviewer.tool must be non-empty"));
    }
    if review.reviewer.model.trim().is_empty() {
        errors.push(String::from("spec review reviewer.model must be non-empty"));
    }
    if !review.reviewer.fresh_session {
        errors.push(String::from(
            "spec review must be produced in a fresh session (reviewer.fresh_session = true)",
        ));
    }
    if !review.problems.is_empty() {
        errors.push(format!(
            "spec review lists {} unresolved problem(s)",
            review.problems.len()
        ));
    }
}

fn validate_spec_review_hash(root: &Path, review: &SpecReviewFile, errors: &mut Vec<String>) {
    if review.spec_file != "spec/behaviour.md" {
        errors.push(format!(
            "spec_file must be \"spec/behaviour.md\", got \"{}\"",
            review.spec_file
        ));
        return;
    }
    if let Err(err) = ensure_no_symlink_components(root, "spec/behaviour.md") {
        errors.push(format!("spec/behaviour.md rejected: {err}"));
        return;
    }
    let spec_path = root.join("spec").join("behaviour.md");
    match sha256_file_normalized(&spec_path) {
        Ok(disk_hash) if disk_hash == review.spec_hash => {}
        Ok(_) => {
            errors.push(String::from(
                "spec_hash in spec review does not match current spec/behaviour.md",
            ));
        }
        Err(err) => {
            errors.push(format!(
                "failed to hash spec/behaviour.md for spec review check: {err}"
            ));
        }
    }
}

fn validate_spec_review_scenarios(
    review: &SpecReviewFile,
    scenario_ids: &[String],
    errors: &mut Vec<String>,
) {
    let expected_set: BTreeSet<&str> = scenario_ids.iter().map(String::as_str).collect();
    let mut seen_ids = BTreeSet::new();

    for entry in &review.scenarios {
        if !seen_ids.insert(entry.id.as_str()) {
            errors.push(format!(
                "duplicate scenario `{}` in spec review",
                entry.id
            ));
        }
        if !expected_set.contains(entry.id.as_str()) {
            errors.push(format!(
                "spec review references unknown scenario `{}` not in spec/behaviour.md",
                entry.id
            ));
        }
        if !entry.ok {
            errors.push(format!(
                "scenario `{}` is marked ok=false in spec review",
                entry.id
            ));
        }
    }

    for expected_id in scenario_ids {
        if !seen_ids.contains(expected_id.as_str()) {
            errors.push(format!(
                "scenario `{expected_id}` is missing from spec review scenarios"
            ));
        }
    }
}
