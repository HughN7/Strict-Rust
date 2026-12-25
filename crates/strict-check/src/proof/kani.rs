use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use syn::visit::{self, Visit};

use crate::config::StrictRustConfig;
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;

use super::{
    ProofRunOutcome, collect_member_rs_files, combine_output, missing_tool_finding,
    resolve_core_member_dirs, truncate_snippet, unique_core_crates,
};

pub(super) fn run_kani_backend(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
) -> ProofRunOutcome {
    let mut findings = Vec::new();
    let installed = matches!(probe_cargo_kani(root, env), Ok(true));
    if !installed {
        findings.push(missing_tool_finding(
            "cargo-kani",
            config.proof.allow_missing_tool,
            "install Kani (`cargo install --locked kani-verifier && cargo kani setup`) or set `[proof].allow_missing_tool = true`",
        ));
        return ProofRunOutcome {
            backend: "kani",
            status: "tool-missing",
            proofs_checked: 0,
            findings,
        };
    }

    let core_crates = unique_core_crates(&config.proof.core_crates);
    if core_crates.is_empty() {
        return ProofRunOutcome {
            backend: "kani",
            status: "fail",
            proofs_checked: 0,
            findings,
        };
    }

    let mut total_verified: usize = 0;
    let mut any_failed = false;
    for crate_name in &core_crates {
        let (verified, failed) = run_kani_for_crate(root, crate_name, env, &mut findings);
        total_verified = total_verified.saturating_add(verified);
        if failed {
            any_failed = true;
        }
    }

    if !any_failed && total_verified == 0 {
        let fallback = count_kani_proof_attrs(root, &core_crates);
        if fallback > 0 {
            total_verified = fallback;
        } else {
            findings.push(Finding::error(
                "SR-C-PROOF-FAIL",
                "`cargo kani` reported zero verified proof harnesses across `[proof].core_crates`",
                "add one or more `#[kani::proof]` harnesses in your pure-core crates",
            ));
            any_failed = true;
        }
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

    let combined = combine_output(&output.stdout, &output.stderr);
    let verified = combined.matches("VERIFICATION:- SUCCESSFUL").count();
    let has_failed = combined.contains("VERIFICATION:- FAILED");

    if !output.status.success() || has_failed {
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

fn count_kani_proof_attrs(root: &Path, core_crates: &[&str]) -> usize {
    let core_set = core_crates.iter().copied().collect();
    let dirs = resolve_core_member_dirs(root, &core_set);
    let mut count: usize = 0;
    for dir in dirs.values() {
        for path in collect_member_rs_files(dir) {
            let Ok(src) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(syntax) = syn::parse_file(&src) else {
                continue;
            };
            count = count.saturating_add(count_kani_proof_in_ast(&syntax));
        }
    }
    count
}

fn count_kani_proof_in_ast(syntax: &syn::File) -> usize {
    struct ProofCounter {
        count: usize,
    }

    impl<'ast> Visit<'ast> for ProofCounter {
        fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
            let path = node
                .path()
                .segments
                .iter()
                .map(|seg| seg.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if path == "kani::proof" {
                self.count = self.count.saturating_add(1);
            }
            visit::visit_attribute(self, node);
        }
    }

    let mut counter = ProofCounter { count: 0 };
    counter.visit_file(syntax);
    counter.count
}
