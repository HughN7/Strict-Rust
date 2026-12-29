use std::path::Path;
use std::time::Instant;

use crate::config::{
    AssuranceTier, ProofBackend, load_config, load_toolchain_channel, load_waivers, today_utc_ymd,
};
use crate::clippy;
use crate::env_scrub;
use crate::nextest;
use crate::output::{Finding, Report};
use crate::policy;
use crate::proof;
use crate::scanner;
use crate::spec_lint;

#[must_use]
pub fn run_fast(root: &Path) -> Report {
    let start = Instant::now();
    let expected_toolchain = load_toolchain_channel(root);
    let scrubbed = env_scrub::scrub_current_env(expected_toolchain.as_deref());
    let mut findings = scrubbed.findings.clone();

    let waivers = match load_waivers(root) {
        Ok(loaded) => loaded,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-S-EXPECT",
                    format!("could not load waivers file: {err}"),
                    "fix TOML syntax in strict-rust.waivers.toml",
                )
                .with_file("strict-rust.waivers.toml"),
            );
            Vec::new()
        }
    };

    findings.extend(policy::check_policy(root));

    let loaded_config = if root.join("strict-rust.toml").is_file() {
        load_config(root).ok()
    } else {
        None
    };
    if std::fs::symlink_metadata(root.join("spec").join("behaviour.md")).is_ok() {
        let spec_res = spec_lint::lint_spec_file(root);
        findings.extend(spec_res.findings);
    }

    if let Some(cfg) = &loaded_config {
        let tier = cfg.assurance_tier().unwrap_or(AssuranceTier::Standard);
        let backend = cfg.proof_backend().unwrap_or(ProofBackend::None);
        if tier == AssuranceTier::Critical || !cfg.proof.core_crates.is_empty() {
            findings.extend(proof::pure_core::check_pure_core(root, cfg));
        }
        if tier == AssuranceTier::Critical || backend != ProofBackend::None {
            findings.extend(proof::anti_cheat::scan_anti_cheat(root));
        }
    }

    let today = today_utc_ymd();
    findings.extend(scanner::scan_workspace(root, &waivers, &today));

    let (clippy_findings, compiled_ok) = clippy::run_clippy(root, &scrubbed);
    findings.extend(clippy_findings);

    if compiled_ok {
        let nextest_res = nextest::run_nextest(root, &scrubbed);
        findings.extend(nextest_res.findings);
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Report::from_findings("fast", findings, duration_ms)
}
