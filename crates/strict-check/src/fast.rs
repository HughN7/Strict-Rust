use std::io::{self, IsTerminal, Read};
use std::path::Path;
use std::time::Instant;

use serde_json::{Value, json};

use crate::RunOutput;
use crate::cli::AgentTool;
use crate::clippy;
use crate::config::{
    AssuranceTier, ProofBackend, load_config, load_toolchain_channel, load_waivers, today_utc_ymd,
};
use crate::env_scrub;
use crate::nextest;
use crate::output::{Finding, Report, Severity, Status};
use crate::policy;
use crate::proof;
use crate::scanner;
use crate::spec_lint;
use crate::spec_review;

#[must_use]
pub fn run_fast_hook(root: &Path, tool: Option<AgentTool>) -> RunOutput {
    match tool {
        None | Some(AgentTool::Claude) => {
            let report = run_fast(root);
            if matches!(report.status, Status::Pass) {
                return allow_silent();
            }
            RunOutput {
                stdout: String::new(),
                stderr: format!(
                    "strict-check fast failed; fix violations before stopping:\n{}",
                    report.render_text()
                ),
                exit_code: 2,
            }
        }
        Some(AgentTool::Codex) => {
            let report = run_fast(root);
            if matches!(report.status, Status::Pass) {
                return allow_silent();
            }
            let reason = format!(
                "strict-check fast failed; fix violations before stopping:\n{}",
                report.render_text()
            );
            let body = serde_json::to_string(&json!({
                "decision": "block",
                "reason": reason,
            }))
            .unwrap_or_else(|_| String::from("{\"decision\":\"block\"}"));
            RunOutput {
                stdout: format!("{body}\n"),
                stderr: String::new(),
                exit_code: 0,
            }
        }
        Some(AgentTool::Antigravity) => {
            let mut stdin_bytes = Vec::new();
            if !io::stdin().is_terminal() {
                let _read_res = io::stdin().read_to_end(&mut stdin_bytes);
            }
            run_antigravity_stop_hook(root, &stdin_bytes)
        }
    }
}

#[must_use]
pub fn run_antigravity_stop_hook(fallback_cwd: &Path, stdin_bytes: &[u8]) -> RunOutput {
    let parsed_val: Option<Value> = if stdin_bytes.is_empty() {
        None
    } else {
        serde_json::from_slice::<Value>(stdin_bytes).ok()
    };
    let obj = parsed_val.as_ref().and_then(Value::as_object);

    if let Some(map) = obj {
        if map.get("continuationActive").and_then(Value::as_bool) == Some(true) {
            return allow_antigravity();
        }
        if let Some(reason) = map.get("terminationReason").and_then(Value::as_str)
            && reason != "NO_TOOL_CALL"
        {
            return allow_antigravity();
        }
    }

    let project_root = crate::hook::resolve_project_root(fallback_cwd, obj);
    let report = run_fast(&project_root);
    if matches!(report.status, Status::Pass) {
        return allow_antigravity();
    }
    let reason = format!(
        "strict-check fast failed; fix violations before stopping:\n{}",
        report.render_text()
    );
    let body = serde_json::to_string(&json!({
        "decision": "continue",
        "reason": reason,
    }))
    .unwrap_or_else(|_| String::from("{\"decision\":\"continue\"}"));
    RunOutput {
        stdout: format!("{body}\n"),
        stderr: String::new(),
        exit_code: 0,
    }
}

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

    findings.extend(policy::check_policy(root, Some(Severity::Warn)));

    let loaded_config = if root.join("strict-rust.toml").is_file() {
        load_config(root).ok()
    } else {
        None
    };
    let require_spec_review = loaded_config
        .as_ref()
        .is_some_and(crate::config::StrictRustConfig::require_spec_review);
    let spec_exists = root.join("spec").join("behaviour.md").is_file();
    if spec_exists || require_spec_review {
        let spec_res = spec_lint::lint_spec_file(root);
        findings.extend(spec_res.findings);
        findings.extend(spec_review::check_spec_review(
            root,
            require_spec_review,
            &spec_res.scenario_ids,
            spec_exists,
        ));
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
        findings.extend(nextest::run_nextest(root, &scrubbed));
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Report::from_findings("fast", findings, duration_ms)
}

fn allow_silent() -> RunOutput {
    RunOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    }
}

fn allow_antigravity() -> RunOutput {
    RunOutput {
        stdout: String::from("{\"decision\":\"allow\"}\n"),
        stderr: String::new(),
        exit_code: 0,
    }
}
