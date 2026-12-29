use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::config::{LockFile, StrictRustConfig, sha256_file_normalized};
use crate::env_scrub::ScrubbedEnv;
use crate::lock;
use crate::nextest;
use crate::output::Finding;
use crate::review::{self, ReviewFile};
use crate::verify_git::{
    collect_touched_paths, is_file_changed_vs_rev, is_lock_changed_vs_base, resolve_merge_base,
};
use crate::verify_mods::verify_locked_test_modules;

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
        let mut flagged_paths = BTreeSet::new();
        locked_files_changed = locked_files_changed
            .saturating_add(check_new_protected(&diff_ctx, &mut flagged_paths, findings));
        locked_files_changed = locked_files_changed.saturating_add(check_protected_completeness(
            &diff_ctx,
            &flagged_paths,
            findings,
        ));
    }

    verify_locked_test_modules(req.root, req.lock_doc, findings);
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
            findings.push(Finding::error("SR-T-HASH", format!("invalid path `{rel_path}` in strict-rust.lock"), "restore strict-rust.lock from the base branch or re-run `strict-check lock`").with_file(rel_path));
            continue;
        }
        if let Err(err) = crate::lock::ensure_no_symlink_components(root, rel_path) {
            changed = changed.saturating_add(1);
            findings.push(Finding::error("SR-T-HASH", format!("locked path `{rel_path}` traverses a symlink: {err}"), "replace the symlink with a regular file").with_file(rel_path));
            continue;
        }
        match sha256_file_normalized(&root.join(rel_path)) {
            Ok(actual) if actual == *expected_hash => {}
            Ok(_) => {
                changed = changed.saturating_add(1);
                findings.push(Finding::error("SR-T-HASH", format!("locked file `{rel_path}` does not match strict-rust.lock hash"), "revert edits to the locked file; builders may not modify locked files").with_file(rel_path));
            }
            Err(_) => {
                changed = changed.saturating_add(1);
                findings.push(Finding::error("SR-T-HASH", format!("locked file `{rel_path}` is missing or unreadable"), "restore the missing locked file").with_file(rel_path));
            }
        }
    }
    changed
}

fn verify_lock_and_review(
    req: &LockCheckRequest<'_>,
    findings: &mut Vec<Finding>,
) -> (String, Option<ReviewFile>, bool) {
    let lock_changed = match is_lock_changed_vs_base(req.root, req.base, req.scrubbed) {
        Ok(changed) => changed,
        Err(err) => {
            findings.push(Finding::error("SR-T-NEW-PROTECTED", format!("failed to compare strict-rust.lock against `{}`: {err}", req.base), "pass a valid --base git ref inside a git repository").with_file("strict-rust.lock"));
            true
        }
    };
    let test_files = load_locked_test_files(req.lock_doc, findings);
    let review_doc = match review::load_review(req.root, &req.lock_doc.review) {
        Ok(doc) => doc,
        Err(err) => {
            if lock_changed {
                emit_lock_changed_error(req.base, &err.to_string(), findings);
            } else {
                findings.push(
                    Finding::error(
                        "SR-T-LOCK-CHANGED",
                        format!("locked review `{}` could not be loaded: {err}", req.lock_doc.review),
                        "restore the review file or re-run test review and `strict-check lock`",
                    )
                    .with_file(&req.lock_doc.review),
                );
            }
            return (String::from("FAIL"), None, false);
        }
    };

    let mut rev_errors =
        review::validate_review(req.root, &review_doc, &test_files, req.spec_scenarios);
    check_review_scenarios_in_lock(&review_doc, req.lock_doc, &mut rev_errors);
    if lock_changed {
        check_review_freshness(req, &mut rev_errors);
    }

    if rev_errors.is_empty() {
        return (
            String::from("PASS (fresh session, hashes match)"),
            Some(review_doc),
            lock_changed,
        );
    }
    emit_invalid_review_errors(req, lock_changed, rev_errors, findings);
    (String::from("FAIL"), None, false)
}

fn emit_invalid_review_errors(
    req: &LockCheckRequest<'_>,
    lock_changed: bool,
    rev_errors: Vec<String>,
    findings: &mut Vec<Finding>,
) {
    for msg in rev_errors {
        if lock_changed {
            emit_lock_changed_error(req.base, &msg, findings);
            continue;
        }
        findings.push(
            Finding::error(
                "SR-T-LOCK-CHANGED",
                format!("locked review `{}` is invalid: {msg}", req.lock_doc.review),
                "have a fresh test-reviewer write a passing review and re-run `strict-check lock`",
            )
            .with_file(&req.lock_doc.review),
        );
    }
}

fn load_locked_test_files(
    lock_doc: &LockFile,
    findings: &mut Vec<Finding>,
) -> BTreeMap<String, String> {
    match lock::filter_test_files(&lock_doc.files) {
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
    }
}

fn emit_lock_changed_error(base: &str, detail: &str, findings: &mut Vec<Finding>) {
    findings.push(
        Finding::error(
            "SR-T-LOCK-CHANGED",
            format!("strict-rust.lock changed vs `{base}` without valid review: {detail}"),
            "revert strict-rust.lock or have a fresh test-reviewer write a passing review and re-run `strict-check lock`",
        )
        .with_file("strict-rust.lock"),
    );
}

fn check_review_freshness(req: &LockCheckRequest<'_>, rev_errors: &mut Vec<String>) {
    let merge_base = match resolve_merge_base(req.root, req.base, req.scrubbed) {
        Ok(sha) => sha,
        Err(err) => {
            rev_errors.push(format!("failed to resolve merge-base with `{}`: {err}", req.base));
            return;
        }
    };
    match is_file_changed_vs_rev(req.root, &merge_base, &req.lock_doc.review, req.scrubbed) {
        Ok(true) => {}
        Ok(false) => rev_errors.push(format!(
            "review `{}` is unchanged since `{}`; cannot authorize strict-rust.lock changes by reusing an old review",
            req.lock_doc.review, req.base
        )),
        Err(err) => rev_errors.push(format!(
            "failed to verify review `{}` changed vs `{merge_base}`: {err}",
            req.lock_doc.review
        )),
    }
}

fn check_review_scenarios_in_lock(
    review_doc: &ReviewFile,
    lock_doc: &LockFile,
    errors: &mut Vec<String>,
) {
    let locked_tests: BTreeSet<&str> = lock_doc.tests.names.iter().map(String::as_str).collect();
    for scenario in &review_doc.scenarios {
        let missing = scenario
            .tests
            .iter()
            .filter(|test_name| !locked_tests.contains(test_name.as_str()));
        for test_name in missing {
            errors.push(format!(
                "review scenario `{}` references test `{test_name}` which is missing from strict-rust.lock [tests].names",
                scenario.id
            ));
        }
    }
}

fn check_new_protected(
    ctx: &ProtectedDiffContext<'_>,
    flagged_paths: &mut BTreeSet<String>,
    findings: &mut Vec<Finding>,
) -> usize {
    let mut count: usize = 0;
    let Ok(globset) = lock::build_globset(ctx.protected_globs) else {
        findings.push(Finding::error("SR-T-NEW-PROTECTED", "failed to compile [paths].protected globs", "fix glob syntax in strict-rust.toml").with_file("strict-rust.toml"));
        return 1;
    };

    let touched_paths = match collect_touched_paths(ctx.root, ctx.base, ctx.env) {
        Ok(paths) => paths,
        Err(err) => {
            findings.push(Finding::error("SR-T-NEW-PROTECTED", format!("failed to inspect git diff against `{}`: {err}", ctx.base), "ensure git is available and --base points to a valid git revision").with_file("strict-rust.lock"));
            return 1;
        }
    };

    for path in touched_paths {
        if path == "strict-rust.lock" || !globset.is_match(&path) {
            continue;
        }
        if !ctx.lock_change_authorized {
            count = count.saturating_add(1);
            flagged_paths.insert(path.clone());
            findings.push(Finding::error("SR-T-NEW-PROTECTED", format!("protected path `{path}` was modified relative to `{}` without an authorized lock update", ctx.base), "revert changes to protected paths; only reviewed Verifier PRs may update protected files").with_file(path));
        } else if ctx.root.join(&path).is_file() && !ctx.lock_doc.files.contains_key(&path) {
            count = count.saturating_add(1);
            flagged_paths.insert(path.clone());
            findings.push(Finding::error("SR-T-NEW-PROTECTED", format!("new protected file `{path}` is not recorded in strict-rust.lock"), "re-run `strict-check lock` so the new protected file hash is locked").with_file(path));
        }
    }
    count
}

fn check_protected_completeness(
    ctx: &ProtectedDiffContext<'_>,
    already_flagged: &BTreeSet<String>,
    findings: &mut Vec<Finding>,
) -> usize {
    let disk_protected = match lock::collect_protected_files(ctx.root, ctx.protected_globs) {
        Ok(files) => files,
        Err(err) => {
            findings.push(Finding::error("SR-T-HASH", format!("failed to scan protected files on disk: {err}"), "remove symlinks and ensure protected files are readable").with_file("strict-rust.toml"));
            return 1;
        }
    };

    let mut missing_count: usize = 0;
    for rel_path in disk_protected.keys() {
        if ctx.lock_doc.files.contains_key(rel_path) || already_flagged.contains(rel_path) {
            continue;
        }
        missing_count = missing_count.saturating_add(1);
        findings.push(Finding::error("SR-T-NEW-PROTECTED", format!("protected file `{rel_path}` on disk is missing from strict-rust.lock"), "remove the unlisted protected file or have the human re-run `strict-check lock` after review").with_file(rel_path));
    }
    missing_count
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
        if lock_doc
            .tests
            .names
            .iter()
            .any(|test_name| lock::scenario_matches_test(id, test_name))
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
