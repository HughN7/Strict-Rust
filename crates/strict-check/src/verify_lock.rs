use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::config::{LockFile, StrictRustConfig, sha256_file_normalized};
use crate::env_scrub::ScrubbedEnv;
use crate::lock;
use crate::nextest;
use crate::output::Finding;
use crate::review::{self, ReviewFile};
use crate::verify_git::{collect_touched_paths, is_lock_changed_vs_base};

pub(crate) struct LockVerifyState {
    pub locked_files_changed: usize,
    pub locked_tests_total: usize,
    pub scenarios_covered: usize,
    pub test_review_status: String,
    pub loaded_review: Option<ReviewFile>,
}

pub(crate) struct LockCheckRequest<'a> {
    pub root: &'a Path,
    pub base: &'a str,
    pub scrubbed: &'a ScrubbedEnv,
    pub lock_doc: &'a LockFile,
    pub config: Option<&'a StrictRustConfig>,
    pub spec_scenarios: &'a [String],
    pub compiled_ok: bool,
}

struct ProtectedDiffContext<'a> {
    root: &'a Path,
    base: &'a str,
    env: &'a ScrubbedEnv,
    protected_globs: &'a [String],
    lock_doc: &'a LockFile,
    lock_change_authorized: bool,
}

pub(crate) fn verify_lock_section(
    req: &LockCheckRequest<'_>,
    findings: &mut Vec<Finding>,
) -> LockVerifyState {
    let mut locked_files_changed = verify_locked_file_hashes(req.root, req.lock_doc, findings);
    let (test_review_status, loaded_review, lock_change_authorized) =
        verify_lock_and_review(req, findings);

    if let Some(cfg) = req.config {
        let diff_ctx = ProtectedDiffContext {
            root: req.root,
            base: req.base,
            env: req.scrubbed,
            protected_globs: &cfg.paths.protected,
            lock_doc: req.lock_doc,
            lock_change_authorized,
        };
        locked_files_changed =
            locked_files_changed.saturating_add(check_new_protected(&diff_ctx, findings));
    }

    if req.compiled_ok {
        verify_locked_test_names(req.root, req.scrubbed, req.lock_doc, findings);
    }

    let scenarios_covered = verify_locked_scenarios(req.lock_doc, req.spec_scenarios, findings);

    LockVerifyState {
        locked_files_changed,
        locked_tests_total: req.lock_doc.tests.names.len(),
        scenarios_covered,
        test_review_status,
        loaded_review,
    }
}

fn verify_locked_file_hashes(
    root: &Path,
    lock_doc: &LockFile,
    findings: &mut Vec<Finding>,
) -> usize {
    let mut changed: usize = 0;
    for (rel_path, expected_hash) in &lock_doc.files {
        if rel_path.contains('\\') || rel_path.contains("..") || rel_path.starts_with('/') {
            changed = changed.saturating_add(1);
            findings.push(
                Finding::error(
                    "SR-T-HASH",
                    format!("invalid path `{rel_path}` in strict-rust.lock"),
                    "restore strict-rust.lock from the base branch or re-run `strict-check lock`",
                )
                .with_file(rel_path),
            );
            continue;
        }
        match sha256_file_normalized(&root.join(rel_path)) {
            Ok(actual) if actual == *expected_hash => {}
            Ok(_) => {
                changed = changed.saturating_add(1);
                findings.push(
                    Finding::error(
                        "SR-T-HASH",
                        format!("locked file `{rel_path}` does not match strict-rust.lock hash"),
                        "revert edits to the locked file; builders may not modify locked files",
                    )
                    .with_file(rel_path),
                );
            }
            Err(_) => {
                changed = changed.saturating_add(1);
                findings.push(
                    Finding::error(
                        "SR-T-HASH",
                        format!("locked file `{rel_path}` is missing or unreadable"),
                        "restore the missing locked file",
                    )
                    .with_file(rel_path),
                );
            }
        }
    }
    changed
}

fn verify_lock_and_review(
    req: &LockCheckRequest<'_>,
    findings: &mut Vec<Finding>,
) -> (String, Option<ReviewFile>, bool) {
    let lock_changed = is_lock_changed_vs_base(req.root, req.base, req.scrubbed);
    let test_files = match lock::filter_test_files(&req.lock_doc.files) {
        Ok(files) => files,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-T-HASH",
                    format!("failed to classify test files in lock: {err}"),
                    "inspect strict-rust.lock entries and re-run `strict-check lock`",
                )
                .with_file("strict-rust.lock"),
            );
            BTreeMap::new()
        }
    };

    let review_doc = match review::load_review(req.root, &req.lock_doc.review) {
        Ok(doc) => doc,
        Err(err) => {
            if lock_changed {
                findings.push(
                    Finding::error(
                        "SR-T-LOCK-CHANGED",
                        format!(
                            "strict-rust.lock changed vs `{}` without valid review: {err}",
                            req.base
                        ),
                        "revert strict-rust.lock or have a fresh test-reviewer write a passing review and re-run `strict-check lock`",
                    )
                    .with_file("strict-rust.lock"),
                );
            }
            return (String::from("FAIL"), None, false);
        }
    };

    let rev_errors = review::validate_review(req.root, &review_doc, &test_files, req.spec_scenarios);
    if rev_errors.is_empty() {
        return (
            String::from("PASS (fresh session, hashes match)"),
            Some(review_doc),
            lock_changed,
        );
    }

    if lock_changed {
        for msg in rev_errors {
            findings.push(
                Finding::error(
                    "SR-T-LOCK-CHANGED",
                    format!(
                        "strict-rust.lock changed vs `{}` without valid review: {msg}",
                        req.base
                    ),
                    "revert strict-rust.lock or have a fresh test-reviewer write a passing review and re-run `strict-check lock`",
                )
                .with_file("strict-rust.lock"),
            );
        }
    }
    (String::from("FAIL"), Some(review_doc), false)
}

fn check_new_protected(ctx: &ProtectedDiffContext<'_>, findings: &mut Vec<Finding>) -> usize {
    let mut count: usize = 0;
    let Ok(globset) = lock::build_globset(ctx.protected_globs) else {
        findings.push(
            Finding::error(
                "SR-T-NEW-PROTECTED",
                "failed to compile [paths].protected globs",
                "fix glob syntax in strict-rust.toml",
            )
            .with_file("strict-rust.toml"),
        );
        return 1;
    };

    for path in collect_touched_paths(ctx.root, ctx.base, ctx.env) {
        if path == "strict-rust.lock" || !globset.is_match(&path) {
            continue;
        }
        if !ctx.lock_change_authorized {
            count = count.saturating_add(1);
            findings.push(
                Finding::error(
                    "SR-T-NEW-PROTECTED",
                    format!(
                        "protected path `{path}` was modified relative to `{}` without an authorized lock update",
                        ctx.base
                    ),
                    "revert changes to protected paths; only reviewed Verifier PRs may update protected files",
                )
                .with_file(path),
            );
        } else if ctx.root.join(&path).is_file() && !ctx.lock_doc.files.contains_key(&path) {
            count = count.saturating_add(1);
            findings.push(
                Finding::error(
                    "SR-T-NEW-PROTECTED",
                    format!("new protected file `{path}` is not recorded in strict-rust.lock"),
                    "re-run `strict-check lock` so the new protected file hash is locked",
                )
                .with_file(path),
            );
        }
    }
    count
}

fn verify_locked_test_names(
    root: &Path,
    scrubbed: &ScrubbedEnv,
    lock_doc: &LockFile,
    findings: &mut Vec<Finding>,
) {
    let listed = match nextest::list_tests(root, scrubbed) {
        Ok(names) => names,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-NAMES",
                format!("{err}"),
                "ensure tests compile and cargo-nextest is installed",
            ));
            return;
        }
    };

    let listed_set: BTreeSet<String> = listed.into_iter().collect();
    if lock_doc.tests.names.is_empty() {
        findings.push(
            Finding::error(
                "SR-T-NAMES",
                "strict-rust.lock lists zero locked test names",
                "have the human run `strict-check lock` after writing locked tests",
            )
            .with_file("strict-rust.lock"),
        );
    }
    for name in &lock_doc.tests.names {
        if !listed_set.contains(name) {
            findings.push(
                Finding::error(
                    "SR-T-NAMES",
                    format!("locked test `{name}` is missing from `cargo nextest list` output"),
                    "restore the deleted test or `#[cfg(test)] mod tests;` declaration",
                )
                .with_file("strict-rust.lock"),
            );
        }
    }
}

fn verify_locked_scenarios(
    lock_doc: &LockFile,
    spec_scenarios: &[String],
    findings: &mut Vec<Finding>,
) -> usize {
    findings.extend(lock::check_scenario_coverage(
        spec_scenarios,
        &lock_doc.tests.names,
    ));

    let mut scenarios_covered: usize = 0;
    let locked_ids: BTreeSet<&str> = lock_doc.scenarios.ids.iter().map(String::as_str).collect();
    for id in spec_scenarios {
        let needle = lock::scenario_needle(id);
        if lock_doc
            .tests
            .names
            .iter()
            .any(|test_name| test_name.to_ascii_lowercase().contains(&needle))
        {
            scenarios_covered = scenarios_covered.saturating_add(1);
        }
        if !locked_ids.contains(id.as_str()) {
            findings.push(
                Finding::error(
                    "SR-T-SCENARIOS",
                    format!(
                        "scenario `{id}` in spec/behaviour.md is not recorded in strict-rust.lock"
                    ),
                    "have the human re-run `strict-check lock` after reviewing tests for the new scenario",
                )
                .with_file("strict-rust.lock"),
            );
        }
    }
    scenarios_covered
}
