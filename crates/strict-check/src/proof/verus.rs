use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use crate::config::StrictRustConfig;
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;

use super::shared::display_rel_path;
use super::{
    ProofRunOutcome, combine_output, missing_tool_finding, truncate_snippet, unique_core_crates,
};

struct VerusEntry {
    crate_name: String,
    rel_path: String,
    is_lib: bool,
}

pub(super) fn run_verus_backend(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
    ci: bool,
) -> ProofRunOutcome {
    let mut findings = Vec::new();
    if !matches!(probe_verus(root, env), Ok(true)) {
        let allow_missing = config.proof.allow_missing_tool && !ci;
        findings.push(missing_tool_finding(
            "verus",
            allow_missing,
            "install `verus` on PATH or set `[proof].allow_missing_tool = true` locally",
        ));
        return ProofRunOutcome {
            backend: "verus",
            status: "tool-missing",
            proofs_checked: 0,
            findings,
        };
    }

    let core_crates = unique_core_crates(&config.proof.core_crates);
    let entries = resolve_verus_entry_targets(root, &core_crates, env, &mut findings);
    if entries.is_empty() {
        findings.push(Finding::error(
            "SR-C-PROOF-FAIL",
            "could not resolve any safe lib/bin entry targets for `[proof].core_crates`",
            "ensure each pure-core crate has valid lib/bin targets inside the workspace",
        ));
        return ProofRunOutcome {
            backend: "verus",
            status: "fail",
            proofs_checked: 0,
            findings,
        };
    }

    let mut per_crate_verified: BTreeMap<String, usize> = BTreeMap::new();
    let mut any_failed = false;
    for entry in &entries {
        let (verified, failed) = run_verus_on_entry(root, entry, env, &mut findings);
        let slot = per_crate_verified
            .entry(entry.crate_name.clone())
            .or_insert(0);
        *slot = slot.saturating_add(verified);
        any_failed |= failed;
    }

    let total_verified = verify_per_crate_counts(&core_crates, &per_crate_verified, &mut findings, &mut any_failed);
    let status = if any_failed || total_verified == 0 {
        "fail"
    } else {
        "pass"
    };
    ProofRunOutcome {
        backend: "verus",
        status,
        proofs_checked: total_verified,
        findings,
    }
}

fn verify_per_crate_counts(
    core_crates: &[&str],
    per_crate_verified: &BTreeMap<String, usize>,
    findings: &mut Vec<Finding>,
    any_failed: &mut bool,
) -> usize {
    let mut total: usize = 0;
    for crate_name in core_crates {
        let count = per_crate_verified.get(*crate_name).copied().unwrap_or(0);
        total = total.saturating_add(count);
        if count == 0 {
            findings.push(Finding::error(
                "SR-C-PROOF-FAIL",
                format!("`verus` reported zero verified proofs on stdout for pure-core crate `{crate_name}`"),
                "add at least one verified `proof fn` item in this pure-core crate",
            ));
            *any_failed = true;
        }
    }
    total
}

fn probe_verus(root: &Path, env: &ScrubbedEnv) -> Result<bool, io::Error> {
    let mut cmd = Command::new("verus");
    cmd.current_dir(root).arg("--version");
    env.apply_to_command(&mut cmd);
    let out = cmd.output()?;
    Ok(out.status.success())
}

fn resolve_verus_entry_targets(
    root: &Path,
    core_crates: &[&str],
    env: &ScrubbedEnv,
    findings: &mut Vec<Finding>,
) -> Vec<VerusEntry> {
    let core_set: BTreeSet<&str> = core_crates.iter().copied().collect();
    let mut map: BTreeMap<(String, String), VerusEntry> = BTreeMap::new();
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["metadata", "--no-deps", "--format-version", "1"]);
    env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            findings.push(Finding::error(
                "SR-C-PROOF-FAIL",
                format!("failed to invoke `cargo metadata` for Verus target discovery: {err}"),
                "ensure `cargo` is installed and workspace manifests are valid",
            ));
            return Vec::new();
        }
    };
    if !output.status.success() {
        let snippet = truncate_snippet(&combine_output(&output.stdout, &output.stderr));
        findings.push(Finding::error(
            "SR-C-PROOF-FAIL",
            format!("`cargo metadata --no-deps` failed for Verus target discovery: {snippet}"),
            "fix workspace manifest errors before running Verus",
        ));
        return Vec::new();
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else {
        findings.push(Finding::error(
            "SR-C-PROOF-FAIL",
            "could not parse `cargo metadata --no-deps` JSON output for Verus",
            "ensure `cargo metadata` outputs valid JSON",
        ));
        return Vec::new();
    };
    if let Some(packages) = val.get("packages").and_then(serde_json::Value::as_array) {
        for pkg in packages {
            collect_pkg_entry_paths(root, pkg, &core_set, &mut map);
        }
    }
    map.into_values().collect()
}

fn collect_pkg_entry_paths(
    root: &Path,
    pkg: &serde_json::Value,
    core_set: &BTreeSet<&str>,
    entries: &mut BTreeMap<(String, String), VerusEntry>,
) {
    let Some(name) = pkg.get("name").and_then(serde_json::Value::as_str) else {
        return;
    };
    if !core_set.contains(name) {
        return;
    }
    let Some(targets) = pkg.get("targets").and_then(serde_json::Value::as_array) else {
        return;
    };
    for target in targets {
        let Some(is_lib) = target_entry_is_lib(target) else {
            continue;
        };
        let Some(src_str) = target.get("src_path").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let raw_rel = display_rel_path(root, Path::new(src_str));
        if let Some(rel) = sanitize_verus_entry_rel(root, &raw_rel) {
            entries.insert(
                (name.to_owned(), rel.clone()),
                VerusEntry {
                    crate_name: name.to_owned(),
                    rel_path: rel,
                    is_lib,
                },
            );
        }
    }
}

fn target_entry_is_lib(target: &serde_json::Value) -> Option<bool> {
    let kinds = target.get("kind").and_then(serde_json::Value::as_array)?;
    let mut is_lib = false;
    let mut is_entry = false;
    for kind_name in kinds.iter().filter_map(serde_json::Value::as_str) {
        if matches!(
            kind_name,
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
        ) {
            is_lib = true;
            is_entry = true;
        } else if kind_name == "bin" {
            is_entry = true;
        }
    }
    is_entry.then_some(is_lib)
}

fn sanitize_verus_entry_rel(root: &Path, rel: &str) -> Option<String> {
    if rel.is_empty() || rel.starts_with('-') || rel.starts_with('/') || rel.contains("..") {
        return None;
    }
    let canon_root = fs::canonicalize(root).ok()?;
    let canon_entry = fs::canonicalize(root.join(rel)).ok()?;
    let root_norm = canon_root.to_string_lossy().replace('\\', "/");
    let entry_norm = canon_entry.to_string_lossy().replace('\\', "/");
    let root_cmp = if cfg!(windows) {
        root_norm.to_ascii_lowercase()
    } else {
        root_norm
    };
    let entry_cmp = if cfg!(windows) {
        entry_norm.to_ascii_lowercase()
    } else {
        entry_norm
    };
    if entry_cmp.starts_with(&format!("{}/", root_cmp.trim_end_matches('/'))) {
        Some(rel.to_owned())
    } else {
        None
    }
}

fn run_verus_on_entry(
    root: &Path,
    entry: &VerusEntry,
    env: &ScrubbedEnv,
    findings: &mut Vec<Finding>,
) -> (usize, bool) {
    let cli_arg = format!("./{}", entry.rel_path);
    let mut cmd = Command::new("verus");
    cmd.current_dir(root);
    if entry.is_lib {
        cmd.arg("--crate-type=lib");
    }
    cmd.arg("--").arg(&cli_arg);
    env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            findings.push(Finding::error(
                "SR-C-PROOF-FAIL",
                format!("failed to invoke `verus -- {cli_arg}`: {err}"),
                "ensure `verus` is installed and executable on PATH",
            ));
            return (0, true);
        }
    };

    // Parse ONLY stdout with line-anchored summary check; require exactly one summary.
    let stdout_text = String::from_utf8_lossy(&output.stdout);
    let (verified, errors, summary_count) = parse_verus_stdout_results(&stdout_text);
    if summary_count != 1 {
        findings.push(Finding::error(
            "SR-C-PROOF-FAIL",
            format!("`verus -- {cli_arg}` emitted {summary_count} `verification results::` lines on stdout (expected exactly 1)"),
            "ensure Verus stdout contains exactly one `verification results::` summary",
        ));
        return (0, true);
    }
    if !output.status.success() || errors > 0 {
        let combined = combine_output(&output.stdout, &output.stderr);
        let snippet = truncate_snippet(&combined);
        findings.push(Finding::error(
            "SR-C-PROOF-FAIL",
            format!("`verus -- {cli_arg}` failed: {snippet}"),
            "fix the failing Verus specification or proof obligations",
        ));
        return (verified, true);
    }

    (verified, false)
}

fn parse_verus_stdout_results(stdout: &str) -> (usize, usize, usize) {
    let marker = "verification results::";
    let mut verified: usize = 0;
    let mut errors: usize = 0;
    let mut summary_count: usize = 0;
    for line in stdout.lines() {
        let Some(after) = line.trim().strip_prefix(marker) else {
            continue;
        };
        summary_count = summary_count.saturating_add(1);
        let (line_v, line_e) = parse_verus_result_line(after);
        verified = verified.saturating_add(line_v);
        errors = errors.saturating_add(line_e);
    }
    (verified, errors, summary_count)
}

fn parse_verus_result_line(line: &str) -> (usize, usize) {
    let tokens: Vec<&str> = line
        .split(|ch: char| ch.is_whitespace() || ch == ',')
        .filter(|tok| !tok.is_empty())
        .collect();
    let mut verified: usize = 0;
    let mut errors: usize = 0;
    for pair in tokens.windows(2) {
        let (Some(num_str), Some(label)) = (pair.first(), pair.get(1)) else {
            continue;
        };
        let Ok(count) = num_str.parse::<usize>() else {
            continue;
        };
        if *label == "verified" {
            verified = verified.saturating_add(count);
        } else if *label == "errors" || *label == "error" {
            errors = errors.saturating_add(count);
        }
    }
    (verified, errors)
}
