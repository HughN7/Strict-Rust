use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::clippy;
use crate::config::{
    AssuranceTier, LockFile, StrictRustConfig, Waiver, load_config, load_lock,
    load_toolchain_channel, load_waivers, today_utc_ymd,
};
use crate::deps::{self, DepsCheckRequest};
use crate::env_scrub::{self, ScrubbedEnv};
use crate::hardened;
use crate::mutants::{self, MutationRequest, MutationSummary};
use crate::nextest;
use crate::output::{Finding, Report, Severity};
use crate::policy;
use crate::proof::{self, ProofVerifySummary};
use crate::receipt::Receipt;
use crate::review::{self, ReviewFile};
use crate::scanner;
use crate::spec_lint;
use crate::spec_review;
use crate::verify_git::resolve_short_sha;
use crate::verify_lock::{LockCheckRequest, LockVerifyState, verify_lock_section};

struct VerifyCtx<'a> {
    root: &'a Path,
    base: &'a str,
    ci: bool,
    scrubbed: ScrubbedEnv,
    findings: Vec<Finding>,
}

struct VerifyInputs {
    waivers: Vec<Waiver>,
    config: Option<StrictRustConfig>,
    spec_scenarios: Vec<String>,
    lock_file: Option<LockFile>,
}

struct TestRunResult {
    total_failures: usize,
    failed_lines: Vec<String>,
}

struct ReceiptInputs<'a> {
    compiled_ok: bool,
    registered_waivers: usize,
    scenarios_total: usize,
    test_run: &'a TestRunResult,
    lock_file: Option<&'a LockFile>,
    lock_state: &'a LockVerifyState,
    deps_outside_catalog: usize,
    deps_too_new: usize,
    mutants: &'a MutationSummary,
    hardened: &'a hardened::HardenedSummary,
    proof: &'a ProofVerifySummary,
}

#[must_use]
pub fn run_verify(root: &Path, base: &str, ci: bool) -> Report {
    let start = Instant::now();
    let expected_toolchain = load_toolchain_channel(root);
    let scrubbed = env_scrub::scrub_current_env(expected_toolchain.as_deref());
    let mut ctx = VerifyCtx {
        root,
        base,
        ci,
        findings: scrubbed.findings.clone(),
        scrubbed,
    };
    let inputs = load_verify_inputs(root, &mut ctx.findings);

    // Pass None for lock_mismatch_severity so verify reports SR-T-HASH (error) without duplicate SR-P-LOCK.
    ctx.findings.extend(policy::check_policy(root, None));
    run_verify_spec_gates(&mut ctx, &inputs);

    let today = today_utc_ymd();
    ctx.findings
        .extend(scanner::scan_workspace(root, &inputs.waivers, &today));

    let (clippy_findings, compiled_ok) = clippy::run_clippy(root, &ctx.scrubbed);
    ctx.findings.extend(clippy_findings);

    let test_run = run_verify_tests(&mut ctx, compiled_ok);
    let lock_state = run_verify_lock(&mut ctx, compiled_ok, &inputs);
    let (outside_catalog, too_new) = run_verify_deps(&mut ctx, inputs.config.as_ref());
    let mut_summary =
        run_verify_mutants(&mut ctx, compiled_ok, &inputs, lock_state.loaded_review.as_ref());
    let hardened_summary = run_verify_hardened(&mut ctx, inputs.config.as_ref());
    let proof_req = proof::ProofGateReq {
        root: ctx.root,
        config: inputs.config.as_ref(),
        env: &ctx.scrubbed,
        ci: ctx.ci,
    };
    let proof_summary = proof::verify_proof_gates(&proof_req, &mut ctx.findings);

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut report = Report::from_findings("verify", std::mem::take(&mut ctx.findings), duration_ms);
    let receipt_inputs = ReceiptInputs {
        compiled_ok,
        registered_waivers: inputs.waivers.len(),
        scenarios_total: inputs.spec_scenarios.len(),
        test_run: &test_run,
        lock_file: inputs.lock_file.as_ref(),
        lock_state: &lock_state,
        deps_outside_catalog: outside_catalog,
        deps_too_new: too_new,
        mutants: &mut_summary,
        hardened: &hardened_summary,
        proof: &proof_summary,
    };
    let receipt = build_verify_receipt(&ctx, inputs.config.as_ref(), &receipt_inputs, &report);
    write_receipt_or_warn(root, &receipt, &mut report);
    report.receipt = Some(receipt);
    report
}

fn write_receipt_or_warn(root: &Path, receipt: &Receipt, report: &mut Report) {
    if let Err(err) = receipt.write_json(root) {
        report.findings.push(
            Finding::warn(
                "SR-T-HASH",
                format!("could not write receipt.json: {err}"),
                "check write permissions on target/strict-rust/",
            )
            .with_file("target/strict-rust/receipt.json"),
        );
    }
}

fn run_verify_spec_gates(ctx: &mut VerifyCtx<'_>, inputs: &VerifyInputs) {
    let spec_res = spec_lint::lint_spec_file(ctx.root);
    ctx.findings.extend(spec_res.findings);
    let require_spec_review = inputs
        .config
        .as_ref()
        .is_some_and(StrictRustConfig::require_spec_review);
    let review_scenarios = if inputs.spec_scenarios.is_empty() {
        &spec_res.scenario_ids
    } else {
        &inputs.spec_scenarios
    };
    ctx.findings.extend(spec_review::check_spec_review(
        ctx.root,
        require_spec_review,
        review_scenarios,
        true,
    ));
}

fn load_verify_inputs(root: &Path, findings: &mut Vec<Finding>) -> VerifyInputs {
    let waivers = match load_waivers(root) {
        Ok(loaded) => loaded,
        Err(err) => {
            findings.push(Finding::error("SR-S-EXPECT", format!("could not load waivers file: {err}"), "fix TOML syntax in strict-rust.waivers.toml").with_file("strict-rust.waivers.toml"));
            Vec::new()
        }
    };
    let config = match load_config(root) {
        Ok(loaded) => Some(loaded),
        Err(err) => {
            findings.push(Finding::error("SR-T-HASH", format!("{err}"), "ensure strict-rust.toml exists and is valid TOML").with_file("strict-rust.toml"));
            None
        }
    };
    let spec_scenarios = match review::parse_spec_scenarios(root) {
        Ok(ids) => ids,
        Err(err) => {
            findings.push(Finding::error("SR-T-SCENARIOS", format!("{err}"), "ensure spec/behaviour.md exists with `## SR-NNN:` headings").with_file("spec/behaviour.md"));
            Vec::new()
        }
    };
    let lock_file = match load_lock(root) {
        Ok(loaded) => Some(loaded),
        Err(err) => {
            findings.push(Finding::error("SR-T-HASH", format!("{err}"), "have the human run `strict-check lock` after a passing test review").with_file("strict-rust.lock"));
            None
        }
    };
    VerifyInputs {
        waivers,
        config,
        spec_scenarios,
        lock_file,
    }
}

fn run_verify_tests(ctx: &mut VerifyCtx<'_>, compiled_ok: bool) -> TestRunResult {
    if !compiled_ok {
        return TestRunResult {
            total_failures: 0,
            failed_lines: Vec::new(),
        };
    }
    let nextest_findings = nextest::run_nextest(ctx.root, &ctx.scrubbed);
    let mut total_failures: usize = 0;
    let mut failed_lines = Vec::new();
    for finding in &nextest_findings {
        if !matches!(finding.severity, Severity::Error) {
            continue;
        }
        total_failures = total_failures.saturating_add(1);
        if finding.message.starts_with("test failed: ") {
            failed_lines.push(finding.message.clone());
        }
    }
    ctx.findings.extend(nextest_findings);
    TestRunResult {
        total_failures,
        failed_lines,
    }
}

fn run_verify_lock(
    ctx: &mut VerifyCtx<'_>,
    compiled_ok: bool,
    inputs: &VerifyInputs,
) -> LockVerifyState {
    let Some(lock_doc) = &inputs.lock_file else {
        return LockVerifyState {
            locked_files_changed: 0,
            locked_tests_total: 0,
            scenarios_covered: 0,
            test_review_status: String::from("MISSING"),
            loaded_review: None,
        };
    };
    let lock_req = LockCheckRequest {
        root: ctx.root,
        base: ctx.base,
        scrubbed: &ctx.scrubbed,
        lock_doc,
        config: inputs.config.as_ref(),
        spec_scenarios: &inputs.spec_scenarios,
        compiled_ok,
    };
    verify_lock_section(&lock_req, &mut ctx.findings)
}

fn run_verify_deps(ctx: &mut VerifyCtx<'_>, config: Option<&StrictRustConfig>) -> (usize, usize) {
    let Some(cfg) = config else {
        return (0, 0);
    };
    let now_secs = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs(),
        Err(err) => {
            ctx.findings.push(Finding::error(
                "SR-D-AGE",
                format!("system clock is before UNIX_EPOCH: {err}"),
                "fix the host system clock before verifying dependency publish ages",
            ));
            return (0, 0);
        }
    };
    let req = DepsCheckRequest {
        root: ctx.root,
        config: cfg,
        env: &ctx.scrubbed,
        now_secs,
        ci: ctx.ci,
    };
    let summary = deps::check_dependencies(&req);
    ctx.findings.extend(summary.findings);
    (summary.outside_catalog, summary.too_new)
}

fn run_verify_mutants(
    ctx: &mut VerifyCtx<'_>,
    compiled_ok: bool,
    inputs: &VerifyInputs,
    review_doc: Option<&ReviewFile>,
) -> MutationSummary {
    let empty = MutationSummary {
        ran: false,
        found: 0,
        killed: 0,
        equivalent: 0,
        unresolved: 0,
        findings: Vec::new(),
    };
    if !compiled_ok {
        return empty;
    }
    let (Some(cfg), Some(lock_doc)) = (&inputs.config, &inputs.lock_file) else {
        return empty;
    };
    let req = MutationRequest {
        root: ctx.root,
        base: ctx.base,
        env: &ctx.scrubbed,
        config: cfg,
        lock_doc,
        review_doc,
    };
    let summary = mutants::run_mutation_gate(&req);
    ctx.findings.extend(summary.findings.clone());
    summary
}

fn run_verify_hardened(
    ctx: &mut VerifyCtx<'_>,
    config: Option<&StrictRustConfig>,
) -> hardened::HardenedSummary {
    let not_applicable = hardened::HardenedSummary {
        bolero_status: "not-applicable",
        no_panic_status: "not-applicable",
        findings: Vec::new(),
    };
    let Some(cfg) = config else {
        return not_applicable;
    };
    let Some(tier) = cfg.assurance_tier() else {
        return not_applicable;
    };
    if tier >= AssuranceTier::Hardened {
        let mut summary = hardened::run_hardened_gates(ctx.root, cfg, &ctx.scrubbed, ctx.ci);
        ctx.findings.extend(std::mem::take(&mut summary.findings));
        return summary;
    }
    not_applicable
}

fn build_verify_receipt(
    ctx: &VerifyCtx<'_>,
    config: Option<&StrictRustConfig>,
    inputs: &ReceiptInputs<'_>,
    report: &Report,
) -> Receipt {
    let unsafe_count = report
        .findings
        .iter()
        .filter(|finding| matches!(finding.rule.as_str(), "SR-S-UNSAFE" | "SR-S-NAKED" | "SR-L-UNSAFE"))
        .count();
    let suppression_count = report
        .findings
        .iter()
        .filter(|finding| matches!(finding.rule.as_str(), "SR-S-ALLOW" | "SR-S-EXPECT" | "SR-L-ALLOW-ATTR"))
        .count();
    let denom = inputs.mutants.found.saturating_sub(inputs.mutants.equivalent);
    let mutation_score_pct = compute_mutation_score_pct(inputs.mutants.killed, denom);
    let (floor_pct, min_age_days) = match config {
        Some(cfg) => (percent_u32(cfg.mutation.score_soft_floor).unwrap_or(80), cfg.min_publish_age_days),
        None => (80_u32, 7_u64),
    };
    let locked_tests_passed = compute_locked_tests_passed(
        inputs.compiled_ok,
        inputs.lock_file,
        inputs.test_run,
    );
    Receipt {
        verdict: String::from(if report.summary.errors == 0 { "PASS" } else { "FAIL" }),
        mode: String::from(if ctx.ci { "CI" } else { "local" }),
        strict_check_version: String::from(env!("CARGO_PKG_VERSION")),
        base_ref: resolve_short_sha(ctx.root, ctx.base, &ctx.scrubbed),
        unsafe_count,
        suppression_count,
        registered_waivers: inputs.registered_waivers,
        locked_files_changed: inputs.lock_state.locked_files_changed,
        test_review_status: inputs.lock_state.test_review_status.clone(),
        locked_tests_passed,
        locked_tests_total: inputs.lock_state.locked_tests_total,
        scenarios_covered: inputs.lock_state.scenarios_covered,
        scenarios_total: inputs.scenarios_total,
        mutants_found: inputs.mutants.found,
        mutants_killed: inputs.mutants.killed,
        mutants_equivalent: inputs.mutants.equivalent,
        mutants_unresolved: inputs.mutants.unresolved,
        mutation_score_pct,
        score_soft_floor_pct: floor_pct,
        new_deps_outside_catalog: inputs.deps_outside_catalog,
        new_deps_too_new: inputs.deps_too_new,
        min_publish_age_days: min_age_days,
        declared_capabilities: derive_declared_capabilities(ctx.root),
        assurance: inputs.proof.assurance.clone(),
        bolero_status: String::from(inputs.hardened.bolero_status),
        no_panic_status: String::from(inputs.hardened.no_panic_status),
        proof_backend: inputs.proof.backend.clone(),
        proof_status: inputs.proof.status.clone(),
        proofs_checked: inputs.proof.proofs_checked,
        proof_cheats_found: inputs.proof.cheats_found,
        not_checked: String::from("business rules, unsafe inside deps"),
        findings: report.findings.clone(),
    }
}

fn compute_locked_tests_passed(
    compiled_ok: bool,
    lock_file: Option<&LockFile>,
    test_run: &TestRunResult,
) -> usize {
    if !compiled_ok {
        return 0;
    }
    let Some(lock_doc) = lock_file else {
        return 0;
    };
    let total = lock_doc.tests.names.len();
    if test_run.total_failures == 0 {
        return total;
    }
    let parsed_fails: Vec<(&str, &str)> = test_run
        .failed_lines
        .iter()
        .filter_map(|line| parse_nextest_fail_line(line))
        .collect();
    if parsed_fails.is_empty() {
        return total.saturating_sub(test_run.total_failures.min(total));
    }

    let mut failed_locked: BTreeSet<&str> = BTreeSet::new();
    for locked_name in &lock_doc.tests.names {
        let hit = parsed_fails
            .iter()
            .any(|(suite, case)| nextest_fail_matches_locked(suite, case, locked_name));
        if hit {
            failed_locked.insert(locked_name.as_str());
        }
    }
    total.saturating_sub(failed_locked.len().min(total))
}

fn parse_nextest_fail_line(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.strip_prefix("test failed: ").unwrap_or(line).trim();
    let (_, after_bracket) = trimmed.split_once("] ")?;
    let mut tokens = after_bracket.split_whitespace().peekable();
    if let Some(first) = tokens.peek().copied()
        && first.starts_with('(')
        && first.ends_with(')')
    {
        let _ = tokens.next();
    }
    let first = tokens.next()?;
    let second = tokens.next();
    match second {
        Some(case) => Some((first, case)),
        None => Some(("", first)),
    }
}

fn nextest_fail_matches_locked(suite: &str, case: &str, locked_name: &str) -> bool {
    if suite.is_empty() {
        return case == locked_name;
    }
    let Some((bin, expected_case)) = locked_name.split_once("::") else {
        return case == locked_name;
    };
    if case != expected_case {
        return false;
    }
    suite == bin || suite.ends_with(&format!("::{bin}"))
}

fn derive_declared_capabilities(root: &Path) -> String {
    let clippy_path = root.join("clippy.toml");
    let Ok(clippy_src) = fs::read_to_string(clippy_path) else {
        return String::from("unknown (clippy.toml unavailable)");
    };
    let Ok(clippy_val) = toml::from_str::<toml::Value>(&clippy_src) else {
        return String::from("unknown (clippy.toml invalid)");
    };
    let disallowed = collect_disallowed_paths(&clippy_val);
    let fs_banned = disallowed.iter().any(|path| path.starts_with("std::fs::"));
    let net_banned = disallowed.iter().any(|path| path.starts_with("std::net::"));
    let has_cap_std = cargo_lock_has_package(root, "cap-std");

    let fs_cap = if has_cap_std && fs_banned {
        "fs cap-std"
    } else if has_cap_std {
        "fs cap-std + std::fs"
    } else if fs_banned {
        "fs none"
    } else {
        "fs std::fs"
    };
    let net_cap = if net_banned { "net none" } else { "net std::net" };
    format!("{fs_cap}, {net_cap} (declared, not proven)")
}

fn collect_disallowed_paths(clippy_val: &toml::Value) -> Vec<String> {
    let mut paths = Vec::new();
    for key in ["disallowed-methods", "disallowed-types"] {
        let Some(entries) = clippy_val.get(key).and_then(toml::Value::as_array) else {
            continue;
        };
        let extracted = entries.iter().filter_map(|entry| {
            entry
                .get("path")
                .and_then(toml::Value::as_str)
                .or_else(|| entry.as_str())
                .map(str::to_owned)
        });
        paths.extend(extracted);
    }
    paths
}

fn cargo_lock_has_package(root: &Path, target: &str) -> bool {
    let Ok(content) = fs::read_to_string(root.join("Cargo.lock")) else {
        return false;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&content) else {
        return false;
    };
    let Some(packages) = parsed.get("package").and_then(toml::Value::as_array) else {
        return false;
    };
    packages
        .iter()
        .any(|pkg| pkg.get("name").and_then(toml::Value::as_str) == Some(target))
}

fn compute_mutation_score_pct(killed: usize, denom: usize) -> Option<u32> {
    if denom == 0 {
        return None;
    }
    let killed_u32 = u32::try_from(killed).ok()?;
    let denom_u32 = u32::try_from(denom).ok()?;
    percent_u32(f64::from(killed_u32) / f64::from(denom_u32))
}

fn percent_u32(ratio: f64) -> Option<u32> {
    let pct_float = (ratio * 100.0).round();
    format!("{pct_float:.0}").parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn nextest_failure_matching_ignores_inline_builder_tests() {
        let locked = vec![
            String::from("app_core::tests::sr_001_overflow"),
            String::from("behaviour::sr_001_sum"),
        ];
        let test_run = TestRunResult {
            total_failures: 2,
            failed_lines: vec![
                String::from("test failed: FAIL [   0.002s] app_core builder_inline::helper_fail"),
                String::from("test failed: FAIL [   0.003s] app_core::behaviour sr_001_sum"),
            ],
        };
        let lock_doc = LockFile {
            schema: 1,
            strict_check_version: String::from("0.1.0"),
            locked_at: String::new(),
            review: String::new(),
            files: std::collections::BTreeMap::new(),
            tests: crate::config::LockedTests { names: locked },
            scenarios: crate::config::LockedScenarios::default(),
        };
        assert_eq!(
            compute_locked_tests_passed(true, Some(&lock_doc), &test_run),
            1
        );
        assert_eq!(
            compute_locked_tests_passed(false, Some(&lock_doc), &test_run),
            0
        );
    }

    #[test]
    fn declared_capabilities_reflects_clippy_and_cargo_lock() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        if fs::write(
            tmp.path().join("clippy.toml"),
            "disallowed-methods = [{ path = \"std::fs::read\" }]\ndisallowed-types = [{ path = \"std::net::TcpStream\" }]\n",
        )
        .is_err()
        {
            return;
        }
        assert_eq!(
            derive_declared_capabilities(tmp.path()),
            "fs none, net none (declared, not proven)"
        );

        if fs::write(
            tmp.path().join("Cargo.lock"),
            "[[package]]\nname = \"cap-std\"\nversion = \"3.0.0\"\n",
        )
        .is_err()
        {
            return;
        }
        assert_eq!(
            derive_declared_capabilities(tmp.path()),
            "fs cap-std, net none (declared, not proven)"
        );
    }
}
