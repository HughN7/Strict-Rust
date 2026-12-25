use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use proc_macro2::{TokenStream, TokenTree};

use crate::config::{StrictRustConfig, normalize_rel_path};
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;

use super::{
    ProofRunOutcome, collect_member_rs_files, combine_output, missing_tool_finding,
    resolve_core_member_dirs, truncate_snippet, unique_core_crates,
};

pub(super) fn run_verus_backend(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
) -> ProofRunOutcome {
    let mut findings = Vec::new();
    if !matches!(probe_verus(root, env), Ok(true)) {
        findings.push(missing_tool_finding(
            "verus",
            config.proof.allow_missing_tool,
            "install `verus` on PATH or set `[proof].allow_missing_tool = true`",
        ));
        return ProofRunOutcome { backend: "verus", status: "tool-missing", proofs_checked: 0, findings };
    }

    let core_crates = unique_core_crates(&config.proof.core_crates);
    let entries = resolve_verus_entry_targets(root, &core_crates, env);
    if entries.is_empty() {
        findings.push(Finding::error(
            "SR-C-PROOF-FAIL",
            "could not resolve any lib/bin entry targets for `[proof].core_crates`",
            "ensure each pure-core crate has `src/lib.rs` or `src/main.rs`",
        ));
        return ProofRunOutcome { backend: "verus", status: "fail", proofs_checked: 0, findings };
    }

    let mut total_verified: usize = 0;
    let mut any_failed = false;
    let mut any_saw_summary = false;
    for entry in &entries {
        let (verified, failed, saw_summary) = run_verus_on_entry(root, entry, env, &mut findings);
        total_verified = total_verified.saturating_add(verified);
        any_failed |= failed;
        any_saw_summary |= saw_summary;
    }

    if !any_failed && total_verified == 0 {
        if !any_saw_summary {
            total_verified = count_verus_proof_fns(root, &core_crates);
        }
        if total_verified == 0 {
            findings.push(Finding::error(
                "SR-C-PROOF-FAIL",
                "`verus` reported zero verified proofs across `[proof].core_crates`",
                "add one or more verified `proof fn` items in your pure-core crates",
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
        backend: "verus",
        status,
        proofs_checked: total_verified,
        findings,
    }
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
) -> Vec<String> {
    let core_set: BTreeSet<&str> = core_crates.iter().copied().collect();
    let mut entries = BTreeSet::new();
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["metadata", "--no-deps", "--format-version", "1"]);
    env.apply_to_command(&mut cmd);

    if let Ok(output) = cmd.output()
        && output.status.success()
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&output.stdout)
        && let Some(packages) = val.get("packages").and_then(serde_json::Value::as_array)
    {
        for pkg in packages {
            collect_pkg_entry_paths(root, pkg, &core_set, &mut entries);
        }
    }

    if entries.is_empty() {
        collect_fallback_entry_paths(root, &core_set, &mut entries);
    }

    entries.into_iter().collect()
}

fn collect_pkg_entry_paths(
    root: &Path,
    pkg: &serde_json::Value,
    core_set: &BTreeSet<&str>,
    entries: &mut BTreeSet<String>,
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
        if let Some(rel) = entry_target_rel_path(root, target) {
            entries.insert(rel);
        }
    }
}

fn entry_target_rel_path(root: &Path, target: &serde_json::Value) -> Option<String> {
    if !target_is_entry_kind(target) {
        return None;
    }
    let src_path = target.get("src_path").and_then(serde_json::Value::as_str)?;
    Some(match normalize_rel_path(root, Path::new(src_path)) {
        Some(rel_path) => rel_path,
        None => src_path.replace('\\', "/"),
    })
}

fn target_is_entry_kind(target: &serde_json::Value) -> bool {
    target
        .get("kind")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|kinds| {
            kinds
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(|kind_name| {
                    matches!(
                        kind_name,
                        "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro" | "bin"
                    )
                })
        })
}

fn collect_fallback_entry_paths(
    root: &Path,
    core_set: &BTreeSet<&str>,
    entries: &mut BTreeSet<String>,
) {
    let members = resolve_core_member_dirs(root, core_set);
    for dir in members.values() {
        push_dir_entry_candidates(root, dir, entries);
    }
}

fn push_dir_entry_candidates(root: &Path, dir: &Path, entries: &mut BTreeSet<String>) {
    for rel_name in ["src/lib.rs", "src/main.rs"] {
        let candidate = dir.join(rel_name);
        if !candidate.is_file() {
            continue;
        }
        let rel = match normalize_rel_path(root, &candidate) {
            Some(rel_path) => rel_path,
            None => candidate.to_string_lossy().replace('\\', "/"),
        };
        entries.insert(rel);
    }
}

fn run_verus_on_entry(
    root: &Path,
    entry: &str,
    env: &ScrubbedEnv,
    findings: &mut Vec<Finding>,
) -> (usize, bool, bool) {
    let mut cmd = Command::new("verus");
    cmd.current_dir(root).arg(entry);
    env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            findings.push(Finding::error(
                "SR-C-PROOF-FAIL",
                format!("failed to invoke `verus {entry}`: {err}"),
                "ensure `verus` is installed and executable on PATH",
            ));
            return (0, true, false);
        }
    };

    let combined = combine_output(&output.stdout, &output.stderr);
    let (verified, errors, saw_summary) = parse_verus_results(&combined);
    if !output.status.success() || errors > 0 {
        let snippet = truncate_snippet(&combined);
        findings.push(Finding::error(
            "SR-C-PROOF-FAIL",
            format!("`verus {entry}` failed: {snippet}"),
            "fix the failing Verus specification or proof obligations",
        ));
        return (verified, true, saw_summary);
    }

    (verified, false, saw_summary)
}

fn parse_verus_results(output: &str) -> (usize, usize, bool) {
    let mut total_verified: usize = 0;
    let mut total_errors: usize = 0;
    let marker = "verification results::";
    let saw_summary = output.contains(marker);
    let mut rest = output;
    while let Some(pos) = rest.find(marker) {
        let after = rest.get(pos.saturating_add(marker.len())..).unwrap_or("");
        let line = after.lines().next().unwrap_or("");
        let (verified, errors) = parse_verus_result_line(line);
        total_verified = total_verified.saturating_add(verified);
        total_errors = total_errors.saturating_add(errors);
        rest = after;
    }
    (total_verified, total_errors, saw_summary)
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

fn count_verus_proof_fns(root: &Path, core_crates: &[&str]) -> usize {
    let core_set = core_crates.iter().copied().collect();
    let dirs = resolve_core_member_dirs(root, &core_set);
    let mut count: usize = 0;
    for path in dirs.values().flat_map(|dir| collect_member_rs_files(dir)) {
        if let Some(file_count) = count_proof_fn_in_file(&path) {
            count = count.saturating_add(file_count);
        }
    }
    count
}

fn count_proof_fn_in_file(path: &Path) -> Option<usize> {
    let src = fs::read_to_string(path).ok()?;
    let stream = syn::parse_str::<TokenStream>(&src).ok()?;
    Some(count_proof_fn_in_tokens(&stream))
}

fn count_proof_fn_in_tokens(stream: &TokenStream) -> usize {
    let mut stack = vec![stream.clone()];
    let mut count: usize = 0;
    while let Some(current) = stack.pop() {
        let trees: Vec<TokenTree> = current.into_iter().collect();
        count = count.saturating_add(scan_proof_fn_chunk(&trees, &mut stack));
    }
    count
}

fn scan_proof_fn_chunk(trees: &[TokenTree], stack: &mut Vec<TokenStream>) -> usize {
    let mut count: usize = 0;
    for idx in 0..trees.len() {
        let is_proof_fn = matches!(
            (trees.get(idx), trees.get(idx.saturating_add(1))),
            (Some(TokenTree::Ident(first)), Some(TokenTree::Ident(second)))
                if first == "proof" && second == "fn"
        );
        if is_proof_fn {
            count = count.saturating_add(1);
        }
        if let Some(TokenTree::Group(group)) = trees.get(idx) {
            stack.push(group.stream());
        }
    }
    count
}
