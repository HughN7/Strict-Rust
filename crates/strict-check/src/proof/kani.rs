use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::process::Command;

use crate::config::StrictRustConfig;
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;

use super::{
    ProofRunOutcome, combine_output, missing_tool_finding, resolve_core_member_dirs,
    truncate_snippet, unique_core_crates,
};

pub(super) fn run_kani_backend(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
    ci: bool,
) -> ProofRunOutcome {
    let mut findings = Vec::new();
    let installed = matches!(probe_cargo_kani(root, env), Ok(true));
    if !installed {
        let allow_missing = config.proof.allow_missing_tool && !ci;
        findings.push(missing_tool_finding(
            "cargo-kani",
            allow_missing,
            "install Kani (`cargo install --locked kani-verifier && cargo kani setup`) or set `[proof].allow_missing_tool = true` locally",
        ));
        return ProofRunOutcome {
            backend: "kani",
            status: "tool-missing",
            proofs_checked: 0,
            findings,
        };
    }

    let core_crates = unique_core_crates(&config.proof.core_crates);
    let core_set: BTreeSet<&str> = core_crates.iter().copied().collect();
    let valid_members = resolve_core_member_dirs(root, &core_set);
    if core_crates.is_empty() {
        return ProofRunOutcome {
            backend: "kani",
            status: "fail",
            proofs_checked: 0,
            findings,
        };
    }

    let mut run_ctx = KaniRunCtx {
        root,
        valid_members: &valid_members,
        env,
        findings: &mut findings,
    };
    let mut total_verified: usize = 0;
    let mut any_failed = false;
    for crate_name in &core_crates {
        let (verified, failed) = run_validated_kani_crate(&mut run_ctx, crate_name);
        total_verified = total_verified.saturating_add(verified);
        any_failed |= failed;
    }

    let status = if any_failed || total_verified == 0 {
        "fail"
    } else {
        "pass"
    };
    ProofRunOutcome {
        backend: "kani",
        status,
        proofs_checked: total_verified,
        findings,
    }
}

struct KaniRunCtx<'a> {
    root: &'a Path,
    valid_members: &'a std::collections::BTreeMap<String, std::path::PathBuf>,
    env: &'a ScrubbedEnv,
    findings: &'a mut Vec<Finding>,
}

fn run_validated_kani_crate(ctx: &mut KaniRunCtx<'_>, crate_name: &str) -> (usize, bool) {
    if !ctx.valid_members.contains_key(crate_name) {
        ctx.findings.push(Finding::error(
            "SR-C-PROOF-FAIL",
            format!("`[proof].core_crates` entry `{crate_name}` is not a valid workspace member"),
            "list only workspace member package names in `[proof].core_crates`",
        ));
        return (0, true);
    }
    let (verified, failed) = run_kani_for_crate(ctx.root, crate_name, ctx.env, ctx.findings);
    if !failed && verified == 0 {
        ctx.findings.push(Finding::error(
            "SR-C-PROOF-FAIL",
            format!("`cargo kani -p {crate_name}` reported zero verified proof harnesses on stdout"),
            "add at least one `#[kani::proof]` harness to this pure-core crate",
        ));
        return (0, true);
    }
    (verified, failed)
}

fn probe_cargo_kani(root: &Path, env: &ScrubbedEnv) -> Result<bool, io::Error> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args(["kani", "--version"]);
    env.apply_to_command(&mut cmd);
    let out = cmd.output()?;
    Ok(out.status.success())
}

fn run_kani_for_crate(
    root: &Path,
    crate_name: &str,
    env: &ScrubbedEnv,
    findings: &mut Vec<Finding>,
) -> (usize, bool) {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args(["kani", "-p", crate_name]);
    env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            findings.push(Finding::error(
                "SR-C-PROOF-FAIL",
                format!("failed to invoke `cargo kani -p {crate_name}`: {err}"),
                "ensure `cargo-kani` is installed and executable on PATH",
            ));
            return (0, true);
        }
    };

    // Parse ONLY stdout (never stderr) using line-anchored markers.
    let stdout_text = String::from_utf8_lossy(&output.stdout);
    let verified = stdout_text
        .lines()
        .filter(|line| line.trim() == "VERIFICATION:- SUCCESSFUL")
        .count();
    let has_failed = stdout_text
        .lines()
        .any(|line| line.trim().starts_with("VERIFICATION:- FAILED"));

    if !output.status.success() || has_failed {
        let combined = combine_output(&output.stdout, &output.stderr);
        let snippet = truncate_snippet(&combined);
        findings.push(Finding::error(
            "SR-C-PROOF-FAIL",
            format!("`cargo kani -p {crate_name}` failed: {snippet}"),
            "fix the failing Kani proof harness before verifying",
        ));
        return (verified, true);
    }

    (verified, false)
}
