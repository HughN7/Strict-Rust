use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::clippy;
use crate::config::{
    LockFile, StrictRustConfig, Waiver, load_config, load_lock, load_toolchain_channel,
    load_waivers, today_utc_ymd,
};
use crate::deps::{self, DepsCheckRequest};
use crate::env_scrub::{self, ScrubbedEnv};
use crate::mutants::{self, MutationRequest, MutationSummary};
use crate::nextest;
use crate::output::{Finding, Report, Severity};
use crate::policy;
use crate::receipt::Receipt;
use crate::review::{self, ReviewFile};
use crate::scanner;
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

struct ReceiptInputs<'a> {
    registered_waivers: usize,
    scenarios_total: usize,
    test_failures: usize,
    lock_state: &'a LockVerifyState,
    deps_outside_catalog: usize,
    deps_too_new: usize,
    mutants: &'a MutationSummary,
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
    let today = today_utc_ymd();
    ctx.findings
        .extend(scanner::scan_workspace(root, &inputs.waivers, &today));

    let (clippy_findings, compiled_ok) = clippy::run_clippy(root, &ctx.scrubbed);
    ctx.findings.extend(clippy_findings);

    let test_failures = run_verify_tests(&mut ctx, compiled_ok);
    let lock_state = run_verify_lock(&mut ctx, compiled_ok, &inputs);
    let (outside_catalog, too_new) = run_verify_deps(&mut ctx, inputs.config.as_ref());
    let mut_summary =
        run_verify_mutants(&mut ctx, compiled_ok, &inputs, lock_state.loaded_review.as_ref());

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut report = Report::from_findings("verify", std::mem::take(&mut ctx.findings), duration_ms);
    let receipt_inputs = ReceiptInputs {
        registered_waivers: inputs.waivers.len(),
        scenarios_total: inputs.spec_scenarios.len(),
        test_failures,
        lock_state: &lock_state,
        deps_outside_catalog: outside_catalog,
        deps_too_new: too_new,
        mutants: &mut_summary,
    };
    let receipt = build_verify_receipt(
        &ctx,
        inputs.config.as_ref(),
        &receipt_inputs,
        &report,
    );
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
    report.receipt = Some(receipt);
    report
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

fn run_verify_tests(ctx: &mut VerifyCtx<'_>, compiled_ok: bool) -> usize {
    if !compiled_ok {
        return 0;
    }
    let nextest_findings = nextest::run_nextest(ctx.root, &ctx.scrubbed);
    let failures = nextest_findings
        .iter()
        .filter(|finding| matches!(finding.severity, Severity::Error))
        .count();
    ctx.findings.extend(nextest_findings);
    failures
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
    let locked_tests_passed = inputs.lock_state.locked_tests_total.saturating_sub(inputs.test_failures);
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
        declared_capabilities: String::from("fs none, net none (declared, not proven)"),
        not_checked: String::from("business rules, unsafe inside deps"),
        findings: report.findings.clone(),
    }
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
