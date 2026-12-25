use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use walkdir::WalkDir;

use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;
use crate::scanner::span_pos;

use super::bolero_ast::{
    BoleroAstInput, BoleroDiscovery, DiscoveredHarness, bolero_output_proves_execution,
    collect_workspace_bolero_keys, inspect_bolero_ast, member_has_bolero_dep,
};
use super::{
    CRATES_IO_SOURCE, HardenedGateReq, MemberPackage, collect_rs_includes, display_rel_path,
    insert_canon_unique, is_test_rs_path, lock_package_source, resolve_include_target,
    truncate_snippet,
};

struct BoleroScanState<'a> {
    root: &'a Path,
    ws_bolero_keys: BTreeSet<String>,
    visited: BTreeSet<PathBuf>,
    queue: VecDeque<(&'a MemberPackage, PathBuf)>,
    discovery: BoleroDiscovery,
    findings: Vec<Finding>,
}

struct BoleroRunCtx<'a> {
    root: &'a Path,
    env: &'a ScrubbedEnv,
    findings: &'a mut Vec<Finding>,
}

pub(super) fn check_bolero_gate(req: &HardenedGateReq<'_>) -> (&'static str, Vec<Finding>) {
    let mut state = BoleroScanState {
        root: req.root,
        ws_bolero_keys: collect_workspace_bolero_keys(req.root),
        visited: BTreeSet::new(),
        queue: VecDeque::new(),
        discovery: BoleroDiscovery::default(),
        findings: Vec::new(),
    };
    if req.ci {
        verify_bolero_lock_source(req.root, &mut state.findings);
    }
    enqueue_member_test_files(req.members, &mut state);
    while let Some((member, path)) = state.queue.pop_front() {
        scan_bolero_file(&mut state, member, &path);
    }

    let explicit_targets = &req.config.hardened.bolero_harnesses;
    record_discovery_errors(explicit_targets, &state.discovery, &mut state.findings);
    if !state.findings.is_empty() {
        return ("fail", state.findings);
    }

    let require_tool = req.config.hardened.require_bolero || req.ci;
    let mut run_ctx = BoleroRunCtx {
        root: req.root,
        env: req.env,
        findings: &mut state.findings,
    };
    let status = match probe_cargo_bolero(req.root, req.env) {
        Ok(true) => {
            run_bolero_harnesses(&mut run_ctx, explicit_targets, &state.discovery.harnesses);
            if state.findings.is_empty() {
                "pass"
            } else {
                "fail"
            }
        }
        Ok(false) | Err(_) if require_tool => {
            state.findings.push(Finding::error(
                "SR-H-BOLERO",
                "`cargo-bolero` is not installed and is required (`require_bolero = true` or `--ci`)",
                "install `cargo-bolero` (`cargo install --locked cargo-bolero`) before verifying",
            ));
            "tool-missing"
        }
        Ok(false) | Err(_) => {
            state.findings.push(Finding::warn(
                "SR-H-BOLERO",
                "`cargo-bolero` is not installed; Bolero AST harness presence and nextest execution verified, fuzz-engine replay skipped",
                "install `cargo-bolero` to run fuzz-engine replay during `strict-check verify`",
            ));
            "tool-missing"
        }
    };

    (status, state.findings)
}

fn verify_bolero_lock_source(root: &Path, findings: &mut Vec<Finding>) {
    match lock_package_source(root, "bolero") {
        Some(source) if source == CRATES_IO_SOURCE => {}
        Some(other) => findings.push(
            Finding::error(
                "SR-H-BOLERO",
                format!("`bolero` in Cargo.lock must come from crates.io in --ci mode, got `{other}`"),
                "use the vetted crates.io `bolero` release instead of an alternative source",
            )
            .with_file("Cargo.lock"),
        ),
        None => findings.push(
            Finding::error(
                "SR-H-BOLERO",
                "`bolero` is missing or not a crates.io registry package in Cargo.lock",
                "add `bolero` from crates.io to dev-dependencies and regenerate Cargo.lock",
            )
            .with_file("Cargo.lock"),
        ),
    }
}

fn enqueue_member_test_files<'a>(
    members: &'a [MemberPackage],
    state: &mut BoleroScanState<'a>,
) {
    for member in members {
        enqueue_single_member_tests(member, state);
    }
}

fn enqueue_single_member_tests<'a>(
    member: &'a MemberPackage,
    state: &mut BoleroScanState<'a>,
) {
    let walker = WalkDir::new(&member.dir)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != "target"
        })
        .flatten();
    for entry in walker {
        if !entry.file_type().is_symlink()
            && entry.file_type().is_file()
            && entry.path().extension().and_then(|ext| ext.to_str()) == Some("rs")
            && is_test_rs_path(&member.dir, entry.path())
            && insert_canon_unique(&mut state.visited, entry.path())
        {
            state.queue.push_back((member, entry.path().to_path_buf()));
        }
    }
}

fn scan_bolero_file<'a>(
    state: &mut BoleroScanState<'a>,
    member: &'a MemberPackage,
    path: &Path,
) {
    let rel_file = display_rel_path(state.root, path);
    let Ok(source) = fs::read_to_string(path) else {
        state.findings.push(
            Finding::error(
                "SR-H-BOLERO",
                format!("could not read workspace test file `{rel_file}`"),
                "ensure the test file is readable UTF-8",
            )
            .with_file(rel_file),
        );
        return;
    };
    let syntax = match syn::parse_file(&source) {
        Ok(parsed) => parsed,
        Err(err) => {
            let (line, col) = span_pos(err.span());
            state.findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    format!("failed to parse workspace test file `{rel_file}`: {err}"),
                    "fix the Rust syntax error in the test file",
                )
                .with_file(rel_file)
                .with_span(line, col),
            );
            return;
        }
    };

    for inc in collect_rs_includes(&syntax, false) {
        if let Some(resolved) = resolve_include_target(path, &member.dir, &inc)
            && insert_canon_unique(&mut state.visited, &resolved)
        {
            state.queue.push_back((member, resolved));
        }
    }

    let has_dep = member_has_bolero_dep(&member.manifest, &state.ws_bolero_keys);
    let input = BoleroAstInput {
        pkg_name: &member.pkg_name,
        rel_file: &rel_file,
        has_bolero_dep: has_dep,
        file_mod: file_module_prefix(path),
        syntax: &syntax,
    };
    inspect_bolero_ast(input, &mut state.discovery, &mut state.findings);
}

fn file_module_prefix(path: &Path) -> Option<String> {
    let stem = path.file_stem().and_then(|name| name.to_str())?;
    if stem == "mod" {
        return path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .map(str::to_owned);
    }
    Some(stem.to_owned())
}

fn record_discovery_errors(
    explicit_targets: &[String],
    discovery: &BoleroDiscovery,
    findings: &mut Vec<Finding>,
) {
    if explicit_targets.is_empty() {
        for loc in &discovery.outside_test {
            findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    "Bolero macro (`bolero::check!` / `bolero::test!`) found outside a `#[test]` function",
                    "place the Bolero harness inside a `#[test]` function or list it in `[hardened].bolero_harnesses`",
                )
                .with_file(loc.rel_file.clone())
                .with_span(loc.line, loc.col),
            );
        }
    }

    if discovery.harnesses.is_empty()
        && (discovery.outside_test.is_empty() || !explicit_targets.is_empty())
    {
        findings.push(Finding::error(
            "SR-H-BOLERO",
            "hardened tier requires at least one Bolero unified property/fuzz harness (`bolero::check!` or `bolero::test!`), but none were found",
            "add a `#[test]` function using `bolero::check!().for_each(...)` or `bolero::test!()`",
        ));
        return;
    }

    for target in explicit_targets {
        if !discovery
            .harnesses
            .iter()
            .any(|harness| harness_matches_target(harness, target))
        {
            findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    format!(
                        "configured `[hardened].bolero_harnesses` target `{target}` did not match any discovered Bolero `#[test]` harness"
                    ),
                    "ensure every entry in `[hardened].bolero_harnesses` names a real `#[test]` function containing `bolero::check!` or `bolero::test!`",
                )
                .with_file("strict-rust.toml"),
            );
        }
    }
}

fn probe_cargo_bolero(root: &Path, env: &ScrubbedEnv) -> Result<bool, io::Error> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args(["bolero", "--version"]);
    env.apply_to_command(&mut cmd);
    let out = cmd.output()?;
    Ok(out.status.success())
}

fn run_bolero_harnesses(
    ctx: &mut BoleroRunCtx<'_>,
    explicit_targets: &[String],
    discovered: &BTreeSet<DiscoveredHarness>,
) {
    if !explicit_targets.is_empty() {
        for target in explicit_targets {
            run_explicit_bolero_target(ctx, target, discovered);
        }
        return;
    }

    for harness in discovered {
        let args = [
            "bolero",
            "test",
            "-p",
            harness.pkg_name.as_str(),
            harness.fn_name.as_str(),
        ];
        let label = format!("cargo bolero test -p {} {}", harness.pkg_name, harness.fn_name);
        run_single_bolero_cmd(ctx, &args, &label);
    }
}

fn run_explicit_bolero_target(
    ctx: &mut BoleroRunCtx<'_>,
    target: &str,
    discovered: &BTreeSet<DiscoveredHarness>,
) {
    let pkg = discovered
        .iter()
        .find(|harness| harness_matches_target(harness, target))
        .map(|harness| harness.pkg_name.as_str());
    if let Some(pkg_name) = pkg {
        run_single_bolero_cmd(
            ctx,
            &["bolero", "test", "-p", pkg_name, target],
            &format!("cargo bolero test -p {pkg_name} {target}"),
        );
    } else {
        run_single_bolero_cmd(
            ctx,
            &["bolero", "test", target],
            &format!("cargo bolero test {target}"),
        );
    }
}

fn harness_matches_target(harness: &DiscoveredHarness, target: &str) -> bool {
    let pkg_ident = harness.pkg_name.replace('-', "_");
    harness.fn_name == target
        || harness.mod_qualified == target
        || target == format!("{}::{}", harness.pkg_name, harness.fn_name)
        || target == format!("{pkg_ident}::{}", harness.fn_name)
        || target == format!("{pkg_ident}::{}", harness.mod_qualified)
}

fn run_single_bolero_cmd(ctx: &mut BoleroRunCtx<'_>, args: &[&str], label: &str) {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(ctx.root).args(args);
    ctx.env.apply_to_command(&mut cmd);

    match cmd.output() {
        Ok(out) if out.status.success() => {
            if !bolero_output_proves_execution(&out.stdout, &out.stderr) {
                let snippet = truncate_snippet(&out.stdout, &out.stderr);
                ctx.findings.push(Finding::error(
                    "SR-H-BOLERO",
                    format!("`{label}` succeeded without proving >= 1 passed, 0 ignored test(s): {snippet}"),
                    "ensure the Bolero harness executes and is not ignored or filtered out",
                ));
            }
        }
        Ok(out) => {
            let snippet = truncate_snippet(&out.stdout, &out.stderr);
            ctx.findings.push(Finding::error(
                "SR-H-BOLERO",
                format!("`{label}` failed: {snippet}"),
                "fix the failing Bolero property/fuzz harness before verifying",
            ));
        }
        Err(err) => {
            ctx.findings.push(Finding::error(
                "SR-H-BOLERO",
                format!("failed to execute `{label}`: {err}"),
                "ensure `cargo-bolero` is executable on PATH",
            ));
        }
    }
}
