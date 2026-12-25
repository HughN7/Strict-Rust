use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::clippy;
use crate::config::{
    load_config, load_lock, load_toolchain_channel, load_waivers, normalize_line_endings,
    sha256_file_normalized, today_utc_ymd,
};
use crate::deps;
use crate::env_scrub::{self, ScrubbedEnv};
use crate::lock;
use crate::mutants;
use crate::nextest;
use crate::output::{Finding, Report, Severity};
use crate::policy;
use crate::receipt::Receipt;
use crate::review;
use crate::scanner;

#[must_use]
pub fn run_verify(root: &Path, base: &str, ci: bool) -> Report {
    let start = Instant::now();
    let expected_toolchain = load_toolchain_channel(root);
    let scrubbed = env_scrub::scrub_current_env(expected_toolchain.as_deref());
    let mut findings = scrubbed.findings.clone();

    let waivers = match load_waivers(root) {
        Ok(w) => w,
        Err(err) => {
            findings.push(Finding::error(
                "SR-S-EXPECT",
                Some(String::from("strict-rust.waivers.toml")),
                None,
                None,
                format!("could not load waivers file: {err}"),
                "fix TOML syntax in strict-rust.waivers.toml",
            ));
            Vec::new()
        }
    };
    let registered_waivers = waivers.len();

    // Pass None for lock_mismatch_severity so verify reports SR-T-HASH (error) without duplicate SR-P-LOCK.
    findings.extend(policy::check_policy(root, None));

    let today = today_utc_ymd();
    findings.extend(scanner::scan_workspace(root, &waivers, &today));

    let (clippy_findings, compiled_ok) = clippy::run_clippy(root, &scrubbed);
    findings.extend(clippy_findings);

    let mut test_failures: usize = 0;
    if compiled_ok {
        let nextest_findings = nextest::run_nextest(root, &scrubbed);
        test_failures = nextest_findings
            .iter()
            .filter(|f| matches!(f.severity, Severity::Error))
            .count();
        findings.extend(nextest_findings);
    }

    let config = match load_config(root) {
        Ok(c) => Some(c),
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-HASH",
                Some(String::from("strict-rust.toml")),
                None,
                None,
                format!("{err}"),
                "ensure strict-rust.toml exists and is valid TOML",
            ));
            None
        }
    };

    let spec_scenarios = match review::parse_spec_scenarios(root) {
        Ok(ids) => ids,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-SCENARIOS",
                Some(String::from("spec/behaviour.md")),
                None,
                None,
                format!("{err}"),
                "ensure spec/behaviour.md exists with `## SR-NNN:` headings",
            ));
            Vec::new()
        }
    };

    let lock_file = match load_lock(root) {
        Ok(l) => Some(l),
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-HASH",
                Some(String::from("strict-rust.lock")),
                None,
                None,
                format!("{err}"),
                "have the human run `strict-check lock` after a passing test review",
            ));
            None
        }
    };

    let mut locked_files_changed: usize = 0;
    let mut locked_tests_total: usize = 0;
    let mut scenarios_covered: usize = 0;
    let mut test_review_status = String::from("MISSING");
    let mut loaded_review: Option<review::ReviewFile> = None;

    if let Some(lock_doc) = &lock_file {
        locked_tests_total = lock_doc.tests.names.len();

        // 1. SR-T-HASH: every file in strict-rust.lock must exist and match its hash.
        for (rel_path, expected_hash) in &lock_doc.files {
            if rel_path.contains('\\') || rel_path.contains("..") || rel_path.starts_with('/') {
                locked_files_changed = locked_files_changed.saturating_add(1);
                findings.push(Finding::error(
                    "SR-T-HASH",
                    Some(rel_path.clone()),
                    None,
                    None,
                    format!("invalid path `{rel_path}` in strict-rust.lock"),
                    "restore strict-rust.lock from the base branch or re-run `strict-check lock`",
                ));
                continue;
            }
            let target = root.join(rel_path);
            match sha256_file_normalized(&target) {
                Ok(actual) if actual == *expected_hash => {}
                Ok(_) => {
                    locked_files_changed = locked_files_changed.saturating_add(1);
                    findings.push(Finding::error(
                        "SR-T-HASH",
                        Some(rel_path.clone()),
                        None,
                        None,
                        format!("locked file `{rel_path}` does not match strict-rust.lock hash"),
                        "revert edits to the locked file; builders may not modify locked files",
                    ));
                }
                Err(_) => {
                    locked_files_changed = locked_files_changed.saturating_add(1);
                    findings.push(Finding::error(
                        "SR-T-HASH",
                        Some(rel_path.clone()),
                        None,
                        None,
                        format!("locked file `{rel_path}` is missing or unreadable"),
                        "restore the missing locked file",
                    ));
                }
            }
        }

        // 2. Load review & SR-T-LOCK-CHANGED check.
        let lock_changed = is_lock_changed_vs_base(root, base, &scrubbed);
        let test_files = match lock::filter_test_files(&lock_doc.files) {
            Ok(tf) => tf,
            Err(err) => {
                findings.push(Finding::error(
                    "SR-T-HASH",
                    Some(String::from("strict-rust.lock")),
                    None,
                    None,
                    format!("failed to classify test files in lock: {err}"),
                    "inspect strict-rust.lock entries and re-run `strict-check lock`",
                ));
                std::collections::BTreeMap::new()
            }
        };

        let mut review_valid = false;
        match review::load_review(root, &lock_doc.review) {
            Ok(review_doc) => {
                let rev_errors =
                    review::validate_review(root, &review_doc, &test_files, &spec_scenarios);
                if rev_errors.is_empty() {
                    review_valid = true;
                    test_review_status = String::from("PASS (fresh session, hashes match)");
                } else {
                    test_review_status = String::from("FAIL");
                    if lock_changed {
                        for msg in rev_errors {
                            findings.push(Finding::error(
                                "SR-T-LOCK-CHANGED",
                                Some(String::from("strict-rust.lock")),
                                None,
                                None,
                                format!("strict-rust.lock changed vs `{base}` without valid review: {msg}"),
                                "revert strict-rust.lock or have a fresh test-reviewer write a passing review and re-run `strict-check lock`",
                            ));
                        }
                    }
                }
                loaded_review = Some(review_doc);
            }
            Err(err) => {
                test_review_status = String::from("FAIL");
                if lock_changed {
                    findings.push(Finding::error(
                        "SR-T-LOCK-CHANGED",
                        Some(String::from("strict-rust.lock")),
                        None,
                        None,
                        format!("strict-rust.lock changed vs `{base}` without valid review: {err}"),
                        "revert strict-rust.lock or have a fresh test-reviewer write a passing review and re-run `strict-check lock`",
                    ));
                }
            }
        }

        let lock_change_authorized = lock_changed && review_valid;

        // 3. SR-T-NEW-PROTECTED: no added/modified/deleted/renamed protected paths vs base unless authorized.
        if let Some(cfg) = &config {
            let new_prot_count = check_new_protected(
                root,
                base,
                &scrubbed,
                &cfg.paths.protected,
                lock_doc,
                lock_change_authorized,
                &mut findings,
            );
            locked_files_changed = locked_files_changed.saturating_add(new_prot_count);
        }

        // 4. SR-T-NAMES: every locked test name must appear in cargo nextest list.
        if compiled_ok {
            match nextest::list_tests(root, &scrubbed) {
                Ok(listed) => {
                    let listed_set: BTreeSet<String> = listed.into_iter().collect();
                    if lock_doc.tests.names.is_empty() {
                        findings.push(Finding::error(
                            "SR-T-NAMES",
                            Some(String::from("strict-rust.lock")),
                            None,
                            None,
                            "strict-rust.lock lists zero locked test names",
                            "have the human run `strict-check lock` after writing locked tests",
                        ));
                    }
                    for name in &lock_doc.tests.names {
                        if !listed_set.contains(name) {
                            findings.push(Finding::error(
                                "SR-T-NAMES",
                                Some(String::from("strict-rust.lock")),
                                None,
                                None,
                                format!("locked test `{name}` is missing from `cargo nextest list` output"),
                                "restore the deleted test or `#[cfg(test)] mod tests;` declaration",
                            ));
                        }
                    }
                }
                Err(err) => {
                    findings.push(Finding::error(
                        "SR-T-NAMES",
                        None,
                        None,
                        None,
                        format!("{err}"),
                        "ensure tests compile and cargo-nextest is installed",
                    ));
                }
            }
        }

        // 5. SR-T-SCENARIOS: bidirectional coverage between spec scenarios and locked tests.
        findings.extend(lock::check_scenario_coverage(
            &spec_scenarios,
            &lock_doc.tests.names,
        ));
        for id in &spec_scenarios {
            let needle = lock::scenario_needle(id);
            if lock_doc
                .tests
                .names
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&needle))
            {
                scenarios_covered = scenarios_covered.saturating_add(1);
            }
        }

        let locked_ids: BTreeSet<&str> = lock_doc.scenarios.ids.iter().map(String::as_str).collect();
        for id in &spec_scenarios {
            if !locked_ids.contains(id.as_str()) {
                findings.push(Finding::error(
                    "SR-T-SCENARIOS",
                    Some(String::from("strict-rust.lock")),
                    None,
                    None,
                    format!("scenario `{id}` in spec/behaviour.md is not recorded in strict-rust.lock"),
                    "have the human re-run `strict-check lock` after reviewing tests for the new scenario",
                ));
            }
        }
    }

    // 6. Dependency checks (SPEC §6.7).
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut outside_catalog: usize = 0;
    let mut too_new: usize = 0;
    if let Some(cfg) = &config {
        let deps_summary = deps::check_dependencies(root, cfg, &scrubbed, now_secs, ci);
        outside_catalog = deps_summary.outside_catalog;
        too_new = deps_summary.too_new;
        findings.extend(deps_summary.findings);
    }

    // 7. Mutation gate (SPEC §6.8).
    let mut mutants_found: usize = 0;
    let mut mutants_killed: usize = 0;
    let mut mutants_equivalent: usize = 0;
    let mut mutants_unresolved: usize = 0;
    if compiled_ok
        && let (Some(cfg), Some(lock_doc)) = (&config, &lock_file)
    {
        let mut_summary = mutants::run_mutation_gate(
            root,
            base,
            &scrubbed,
            cfg,
            lock_doc,
            loaded_review.as_ref(),
        );
        mutants_found = mut_summary.found;
        mutants_killed = mut_summary.killed;
        mutants_equivalent = mut_summary.equivalent;
        mutants_unresolved = mut_summary.unresolved;
        findings.extend(mut_summary.findings);
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut report = Report::from_findings("verify", findings, duration_ms);

    let unsafe_count = report
        .findings
        .iter()
        .filter(|f| f.rule == "SR-S-UNSAFE" || f.rule == "SR-S-NAKED" || f.rule == "SR-L-UNSAFE")
        .count();
    let suppression_count = report
        .findings
        .iter()
        .filter(|f| f.rule == "SR-S-ALLOW" || f.rule == "SR-S-EXPECT" || f.rule == "SR-L-ALLOW-ATTR")
        .count();
    let locked_tests_passed = locked_tests_total.saturating_sub(test_failures);
    let denom = mutants_found.saturating_sub(mutants_equivalent);
    let mutation_score_pct = if denom > 0 {
        let pct_f = (f64::from(u32::try_from(mutants_killed).unwrap_or(u32::MAX))
            / f64::from(u32::try_from(denom).unwrap_or(1))
            * 100.0)
            .round();
        let pct_str = format!("{pct_f:.0}");
        pct_str.parse::<u32>().ok()
    } else {
        None
    };
    let (floor_pct, min_age_days) = config.as_ref().map_or((80_u32, 7_u64), |c| {
        let floor_str = format!("{:.0}", (c.mutation.score_soft_floor * 100.0).round());
        (floor_str.parse::<u32>().unwrap_or(80), c.min_publish_age_days)
    });

    let base_short = resolve_short_sha(root, base, &scrubbed);
    let verdict = if report.summary.errors == 0 {
        String::from("PASS")
    } else {
        String::from("FAIL")
    };

    let receipt = Receipt {
        verdict,
        mode: String::from(if ci { "CI" } else { "local" }),
        strict_check_version: String::from(env!("CARGO_PKG_VERSION")),
        base_ref: base_short,
        unsafe_count,
        suppression_count,
        registered_waivers,
        locked_files_changed,
        test_review_status,
        locked_tests_passed,
        locked_tests_total,
        scenarios_covered,
        scenarios_total: spec_scenarios.len(),
        mutants_found,
        mutants_killed,
        mutants_equivalent,
        mutants_unresolved,
        mutation_score_pct,
        score_soft_floor_pct: floor_pct,
        new_deps_outside_catalog: outside_catalog,
        new_deps_too_new: too_new,
        min_publish_age_days: min_age_days,
        declared_capabilities: String::from("fs none, net none (declared, not proven)"),
        not_checked: String::from("business rules, unsafe inside deps"),
        findings: report.findings.clone(),
    };

    if let Err(err) = receipt.write_json(root) {
        report.findings.push(Finding::warn(
            "SR-T-HASH",
            Some(String::from("target/strict-rust/receipt.json")),
            None,
            None,
            format!("could not write receipt.json: {err}"),
            "check write permissions on target/strict-rust/",
        ));
    }

    report.receipt = Some(receipt);
    report
}

fn resolve_short_sha(root: &Path, base: &str, env: &ScrubbedEnv) -> String {
    let mut cmd = Command::new("git");
    cmd.current_dir(root).args(["rev-parse", "--short", base]);
    env.apply_to_command(&mut cmd);
    if let Ok(output) = cmd.output()
        && output.status.success()
    {
        let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !sha.is_empty() {
            return sha;
        }
    }
    base.to_owned()
}

fn is_lock_changed_vs_base(root: &Path, base: &str, env: &ScrubbedEnv) -> bool {
    let spec = format!("{base}:strict-rust.lock");
    let mut cmd = Command::new("git");
    cmd.current_dir(root).args(["show", &spec]);
    env.apply_to_command(&mut cmd);

    let Ok(output) = cmd.output() else {
        return true;
    };
    if !output.status.success() {
        return true;
    }

    let Ok(disk_bytes) = fs::read(root.join("strict-rust.lock")) else {
        return true;
    };

    normalize_line_endings(&output.stdout) != normalize_line_endings(&disk_bytes)
}

fn check_new_protected(
    root: &Path,
    base: &str,
    env: &ScrubbedEnv,
    protected_globs: &[String],
    lock_doc: &crate::config::LockFile,
    lock_change_authorized: bool,
    findings: &mut Vec<Finding>,
) -> usize {
    let mut count: usize = 0;
    let Ok(globset) = lock::build_globset(protected_globs) else {
        findings.push(Finding::error(
            "SR-T-NEW-PROTECTED",
            Some(String::from("strict-rust.toml")),
            None,
            None,
            "failed to compile [paths].protected globs",
            "fix glob syntax in strict-rust.toml",
        ));
        return 1;
    };

    let touched = collect_touched_paths(root, base, env);
    for path in touched {
        if path == "strict-rust.lock" {
            continue;
        }
        if !globset.is_match(&path) {
            continue;
        }
        if !lock_change_authorized {
            count = count.saturating_add(1);
            findings.push(Finding::error(
                "SR-T-NEW-PROTECTED",
                Some(path.clone()),
                None,
                None,
                format!("protected path `{path}` was modified relative to `{base}` without an authorized lock update"),
                "revert changes to protected paths; only reviewed Verifier PRs may update protected files",
            ));
        } else if root.join(&path).is_file() && !lock_doc.files.contains_key(&path) {
            count = count.saturating_add(1);
            findings.push(Finding::error(
                "SR-T-NEW-PROTECTED",
                Some(path.clone()),
                None,
                None,
                format!("new protected file `{path}` is not recorded in strict-rust.lock"),
                "re-run `strict-check lock` so the new protected file hash is locked",
            ));
        }
    }
    count
}

fn collect_touched_paths(root: &Path, base: &str, env: &ScrubbedEnv) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();

    let range = format!("{base}...HEAD");
    if let Some(stdout) = run_git_stdout(root, env, &["diff", "--name-status", &range]) {
        parse_name_status(&stdout, &mut paths);
    }

    if let Some(stdout) = run_git_stdout(root, env, &["diff", "--name-status", base]) {
        parse_name_status(&stdout, &mut paths);
    }

    if let Some(stdout) =
        run_git_stdout(root, env, &["status", "--porcelain", "--untracked-files=all"])
    {
        parse_porcelain(&stdout, &mut paths);
    }

    paths
}

fn run_git_stdout(root: &Path, env: &ScrubbedEnv, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(root).args(args);
    env.apply_to_command(&mut cmd);
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn clean_git_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    unquoted.replace('\\', "/")
}

fn parse_name_status(stdout: &str, out: &mut BTreeSet<String>) {
    for line in stdout.lines() {
        let mut parts = line.split('\t');
        let Some(_status) = parts.next() else {
            continue;
        };
        for field in parts {
            let cleaned = clean_git_path(field);
            if !cleaned.is_empty() {
                out.insert(cleaned);
            }
        }
    }
}

fn parse_porcelain(stdout: &str, out: &mut BTreeSet<String>) {
    for line in stdout.lines() {
        let Some(rest) = line.get(3..) else {
            continue;
        };
        if let Some((old_path, new_path)) = rest.split_once(" -> ") {
            let old_clean = clean_git_path(old_path);
            let new_clean = clean_git_path(new_path);
            if !old_clean.is_empty() {
                out.insert(old_clean);
            }
            if !new_clean.is_empty() {
                out.insert(new_clean);
            }
        } else {
            let cleaned = clean_git_path(rest);
            if !cleaned.is_empty() {
                out.insert(cleaned);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_git_name_status_and_porcelain_renames() {
        let mut out = BTreeSet::new();
        parse_name_status(
            "M\tcrates/a/src/lib.rs\nR100\tcrates/a/tests/old.rs\tcrates/a/tests/new.rs\n",
            &mut out,
        );
        assert!(out.contains("crates/a/src/lib.rs"));
        assert!(out.contains("crates/a/tests/old.rs"));
        assert!(out.contains("crates/a/tests/new.rs"));

        let mut p_out = BTreeSet::new();
        parse_porcelain(
            "?? crates/a/tests/rogue.rs\nR  old.rs -> new.rs\n",
            &mut p_out,
        );
        assert!(p_out.contains("crates/a/tests/rogue.rs"));
        assert!(p_out.contains("old.rs"));
        assert!(p_out.contains("new.rs"));
    }
}
