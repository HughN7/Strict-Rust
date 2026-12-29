pub mod anti_cheat;
mod anti_cheat_assume;
mod anti_cheat_collect;
mod anti_cheat_contradict;
mod anti_cheat_eval;
mod anti_cheat_helpers;
mod anti_cheat_macros;
mod anti_cheat_scope;
mod anti_cheat_types;
mod anti_cheat_wrap;
mod kani;
pub mod pure_core;
mod pure_core_deps;
mod pure_core_macros;
mod pure_core_manifest;
mod shared;
mod verus;

pub(crate) use shared::display_rel_path;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{AssuranceTier, ProofBackend, StrictRustConfig, discover_workspace_members};
use crate::env_scrub::ScrubbedEnv;
use crate::output::{Finding, Severity};

#[derive(Debug, Clone)]
pub struct ProofRunOutcome {
    pub backend: &'static str,
    pub status: &'static str,
    pub proofs_checked: usize,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct ProofVerifySummary {
    pub assurance: String,
    pub backend: String,
    pub status: String,
    pub proofs_checked: usize,
    pub cheats_found: usize,
}

pub struct ProofGateReq<'a> {
    pub root: &'a Path,
    pub config: Option<&'a StrictRustConfig>,
    pub env: &'a ScrubbedEnv,
    pub ci: bool,
}

#[must_use]
pub fn verify_proof_gates(
    req: &ProofGateReq<'_>,
    findings: &mut Vec<Finding>,
) -> ProofVerifySummary {
    let Some(cfg) = req.config else {
        return ProofVerifySummary {
            assurance: String::from("standard"),
            backend: String::from("none"),
            status: String::from("not-applicable"),
            proofs_checked: 0,
            cheats_found: 0,
        };
    };
    let tier = cfg.assurance_tier();
    let is_critical = tier == Some(AssuranceTier::Critical);
    let backend_enum = cfg.proof_backend().unwrap_or(ProofBackend::None);

    let pure_core_errors = count_pure_core_errors(req.root, cfg, is_critical, findings);

    let ran_anti_cheat = is_critical || backend_enum != ProofBackend::None;
    let cheats_found = if ran_anti_cheat {
        let cheat_findings = anti_cheat::scan_anti_cheat(req.root);
        let count = cheat_findings.len();
        findings.extend(cheat_findings);
        count
    } else {
        0
    };

    let input = SummaryInput {
        is_critical,
        backend_enum,
        ran_anti_cheat,
        pure_core_errors,
        cheats_found,
    };
    finalize_proof_summary(req, cfg, &input, findings)
}

fn count_pure_core_errors(
    root: &Path,
    cfg: &StrictRustConfig,
    is_critical: bool,
    findings: &mut Vec<Finding>,
) -> usize {
    if !is_critical && cfg.proof.core_crates.is_empty() {
        return 0;
    }
    let pc_findings = pure_core::check_pure_core(root, cfg);
    let errs = pc_findings
        .iter()
        .filter(|finding| matches!(finding.severity, Severity::Error))
        .count();
    findings.extend(pc_findings);
    errs
}

struct SummaryInput {
    is_critical: bool,
    backend_enum: ProofBackend,
    ran_anti_cheat: bool,
    pure_core_errors: usize,
    cheats_found: usize,
}

fn finalize_proof_summary(
    req: &ProofGateReq<'_>,
    cfg: &StrictRustConfig,
    input: &SummaryInput,
    findings: &mut Vec<Finding>,
) -> ProofVerifySummary {
    if input.is_critical {
        let outcome = run_proof_runner_with_mode(req.root, cfg, req.env, req.ci);
        findings.extend(outcome.findings);
        let status = if input.cheats_found > 0 || input.pure_core_errors > 0 {
            "fail"
        } else {
            outcome.status
        };
        return ProofVerifySummary {
            assurance: cfg.assurance.clone(),
            backend: String::from(outcome.backend),
            status: String::from(status),
            proofs_checked: outcome.proofs_checked,
            cheats_found: input.cheats_found,
        };
    }

    let status = if input.cheats_found > 0 || input.pure_core_errors > 0 {
        "fail"
    } else {
        "not-applicable"
    };
    let backend = if input.ran_anti_cheat {
        input.backend_enum.as_str()
    } else {
        "none"
    };
    ProofVerifySummary {
        assurance: cfg.assurance.clone(),
        backend: String::from(backend),
        status: String::from(status),
        proofs_checked: 0,
        cheats_found: input.cheats_found,
    }
}

#[must_use]
pub fn run_proof_runner(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
) -> ProofRunOutcome {
    run_proof_runner_with_mode(root, config, env, false)
}

fn run_proof_runner_with_mode(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
    ci: bool,
) -> ProofRunOutcome {
    if config.assurance_tier() != Some(AssuranceTier::Critical) {
        return ProofRunOutcome {
            backend: config.proof_backend().map_or("none", ProofBackend::as_str),
            status: "not-applicable",
            proofs_checked: 0,
            findings: Vec::new(),
        };
    }

    let Some(backend) = config.proof_backend() else {
        return ProofRunOutcome {
            backend: "none",
            status: "fail",
            proofs_checked: 0,
            findings: Vec::new(),
        };
    };

    match backend {
        ProofBackend::None if ci => ProofRunOutcome {
            backend: "none",
            status: "fail",
            proofs_checked: 0,
            findings: vec![
                Finding::error(
                    "SR-C-TOOL-MISSING",
                    "critical tier with `[proof].backend = \"none\"` is forbidden in `--ci` mode",
                    "set `[proof].backend` to \"kani\" or \"verus\" and install the prover in CI",
                )
                .with_file("strict-rust.toml"),
            ],
        },
        ProofBackend::None => ProofRunOutcome {
            backend: "none",
            status: "none",
            proofs_checked: 0,
            findings: vec![
                Finding::warn(
                    "SR-C-TOOL-MISSING",
                    "critical tier configured with `[proof].backend = \"none\"`; formal proof execution skipped",
                    "set `[proof].backend` to \"kani\" or \"verus\" and install the prover binary",
                )
                .with_file("strict-rust.toml"),
            ],
        },
        ProofBackend::Kani => kani::run_kani_backend(root, config, env, ci),
        ProofBackend::Verus => verus::run_verus_backend(root, config, env, ci),
    }
}

pub(super) fn resolve_core_member_dirs(
    root: &Path,
    core_set: &BTreeSet<&str>,
) -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    let Ok(members) = discover_workspace_members(root) else {
        return out;
    };
    for dir in members {
        let Ok(content) = fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        let Ok(manifest) = toml::from_str::<toml::Value>(&content) else {
            continue;
        };
        if let Some(pkg_name) = manifest
            .get("package")
            .and_then(|pkg| pkg.get("name"))
            .and_then(toml::Value::as_str)
            && core_set.contains(pkg_name)
        {
            out.insert(pkg_name.to_owned(), dir);
        }
    }
    out
}

pub(super) fn missing_tool_finding(
    tool_name: &str,
    allow_missing: bool,
    fix_hint: &str,
) -> Finding {
    let severity = if allow_missing {
        Severity::Warn
    } else {
        Severity::Error
    };
    let msg = if allow_missing {
        format!(
            "`{tool_name}` is not installed on PATH; proof execution skipped (`allow_missing_tool = true`)"
        )
    } else {
        format!(
            "`{tool_name}` is not installed on PATH and critical tier requires it (`allow_missing_tool = false` or `--ci`)"
        )
    };
    Finding {
        rule: String::from("SR-C-TOOL-MISSING"),
        severity,
        file: None,
        line: None,
        col: None,
        message: msg,
        fix_hint: String::from(fix_hint),
    }
}

pub(super) fn unique_core_crates(core_crates: &[String]) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for name in core_crates {
        if seen.insert(name.as_str()) {
            out.push(name.as_str());
        }
    }
    out
}

pub(super) fn combine_output(stdout: &[u8], stderr: &[u8]) -> String {
    let out = String::from_utf8_lossy(stdout);
    let err = String::from_utf8_lossy(stderr);
    format!("{}\n{}", err.trim(), out.trim())
}

pub(super) fn truncate_snippet(combined: &str) -> String {
    let trimmed = combined.trim();
    let mut snippet: String = trimmed.chars().take(600).collect();
    if trimmed.chars().count() > 600 {
        snippet.push_str("...");
    }
    snippet
}
