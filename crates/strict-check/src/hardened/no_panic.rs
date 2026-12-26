use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use walkdir::WalkDir;

use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;
use crate::scanner::span_pos;

use super::no_panic_ast::{NoPanicAstInput, inspect_no_panic_ast};
use super::profiles::validate_release_profiles;
use super::{
    HardenedGateReq, MemberPackage, collect_rs_includes, display_rel_path,
    insert_canon_unique, is_test_rs_path, resolve_include_target, truncate_snippet,
    verify_lock_package_is_crates_io,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetBuildKind {
    LibOnly,
    BinsOnly,
    MixedOrOther,
}

struct NoPanicTarget<'a> {
    member: &'a MemberPackage,
    aliases: BTreeSet<String>,
}

struct NoPanicScanState<'a> {
    root: &'a Path,
    visited: BTreeSet<PathBuf>,
    queue: VecDeque<PathBuf>,
    no_panic_count: usize,
    is_bin_only: bool,
    aliases: &'a BTreeSet<String>,
    findings: &'a mut Vec<Finding>,
}

struct ReleaseBuildCtx<'a> {
    root: &'a Path,
    env: &'a ScrubbedEnv,
    findings: &'a mut Vec<Finding>,
}

pub(super) fn check_no_panic_gate(req: &HardenedGateReq<'_>) -> (&'static str, Vec<Finding>) {
    let mut findings = Vec::new();
    validate_release_profiles(req.root, &mut findings);
    let ws_no_panic_keys = collect_workspace_no_panic_keys(req.root);
    let targets = if !req.config.hardened.no_panic_crates.is_empty() {
        select_configured_no_panic_crates(
            &req.config.hardened.no_panic_crates,
            req.members,
            &ws_no_panic_keys,
            &mut findings,
        )
    } else {
        auto_detect_no_panic_crates(req.members, &ws_no_panic_keys)
    };

    if targets.is_empty() {
        let status = handle_empty_no_panic_targets(req, &mut findings);
        return (status, findings);
    }

    if req.ci {
        verify_no_panic_lock_source(req.root, &mut findings);
    }
    let target_kinds = query_target_kinds(req.root, req.env);
    for target in &targets {
        let kind = target_kinds
            .get(&target.member.pkg_name)
            .copied()
            .unwrap_or(TargetBuildKind::MixedOrOther);
        check_target_no_panic_attrs(
            req.root,
            target,
            kind == TargetBuildKind::BinsOnly,
            &mut findings,
        );
    }
    if !findings.is_empty() {
        return ("fail", findings);
    }

    let mut build_ctx = ReleaseBuildCtx {
        root: req.root,
        env: req.env,
        findings: &mut findings,
    };
    for target in &targets {
        let kind = target_kinds
            .get(&target.member.pkg_name)
            .copied()
            .unwrap_or(TargetBuildKind::MixedOrOther);
        run_release_no_panic_build(&mut build_ctx, target.member, kind);
    }

    let status = if findings.is_empty() { "pass" } else { "fail" };
    (status, findings)
}

fn handle_empty_no_panic_targets(
    req: &HardenedGateReq<'_>,
    findings: &mut Vec<Finding>,
) -> &'static str {
    let had_errors = !findings.is_empty();
    let should_emit = !had_errors || (req.config.hardened.no_panic_crates.is_empty() && req.ci);
    if should_emit {
        emit_unconfigured_no_panic(req.config.hardened.require_no_panic || req.ci, findings);
    }
    if findings.iter().any(|finding| matches!(finding.severity, crate::output::Severity::Error)) {
        "fail"
    } else {
        "unconfigured"
    }
}

fn verify_no_panic_lock_source(root: &Path, findings: &mut Vec<Finding>) {
    if let Err(reason) = verify_lock_package_is_crates_io(root, "no-panic") {
        findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                reason,
                "use the vetted crates.io `no-panic` release and remove local/git overrides",
            )
            .with_file("Cargo.lock"),
        );
    }
}

fn auto_detect_no_panic_crates<'a>(
    members: &'a [MemberPackage],
    ws_no_panic_keys: &BTreeSet<String>,
) -> Vec<NoPanicTarget<'a>> {
    members
        .iter()
        .filter_map(|member| {
            let aliases = collect_member_no_panic_aliases(&member.manifest, ws_no_panic_keys);
            if aliases.is_empty() {
                None
            } else {
                Some(NoPanicTarget { member, aliases })
            }
        })
        .collect()
}

fn select_configured_no_panic_crates<'a>(
    configured: &[String],
    members: &'a [MemberPackage],
    ws_no_panic_keys: &BTreeSet<String>,
    findings: &mut Vec<Finding>,
) -> Vec<NoPanicTarget<'a>> {
    let by_name: BTreeMap<&str, &MemberPackage> = members
        .iter()
        .map(|member| (member.pkg_name.as_str(), member))
        .collect();
    let mut selected = Vec::new();
    let mut seen = BTreeSet::new();
    for crate_name in configured {
        let Some(member) = by_name.get(crate_name.as_str()) else {
            findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!("configured `[hardened].no_panic_crates` entry `{crate_name}` is not a workspace member"),
                    "list only valid workspace member package names in `[hardened].no_panic_crates`",
                )
                .with_file("strict-rust.toml"),
            );
            continue;
        };
        if !seen.insert(crate_name.as_str()) {
            continue;
        }
        let aliases = collect_member_no_panic_aliases(&member.manifest, ws_no_panic_keys);
        if aliases.is_empty() {
            findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!("configured `[hardened].no_panic_crates` entry `{crate_name}` does not declare `no-panic` in [dependencies]"),
                    "add `no-panic` to the crate's [dependencies] in Cargo.toml",
                )
                .with_file(member.rel_manifest.clone()),
            );
            continue;
        }
        selected.push(NoPanicTarget { member, aliases });
    }
    selected
}

fn emit_unconfigured_no_panic(require_no_panic: bool, findings: &mut Vec<Finding>) {
    if require_no_panic {
        findings.push(Finding::error(
            "SR-H-NO-PANIC",
            "`no-panic` is not configured and is required (`require_no_panic = true` or `--ci`)",
            "add `no-panic` to a crate's `[dependencies]` and annotate panic-free functions with `#[no_panic]`",
        ));
    } else {
        findings.push(Finding::warn(
            "SR-H-NO-PANIC",
            "`no-panic` is not configured; release linker panic-freedom gate skipped",
            "add `no-panic` and `#[no_panic]` functions (or configure `[hardened].no_panic_crates`) for linker-level panic-freedom verification",
        ));
    }
}

fn collect_workspace_no_panic_keys(root: &Path) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let Ok(content) = fs::read_to_string(root.join("Cargo.toml")) else {
        return keys;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&content) else {
        return keys;
    };
    let Some(ws_deps) = parsed
        .get("workspace")
        .and_then(|ws| ws.get("dependencies"))
        .and_then(toml::Value::as_table)
    else {
        return keys;
    };
    for (dep_key, spec) in ws_deps {
        let actual_pkg = spec
            .as_table()
            .and_then(|tbl| tbl.get("package"))
            .and_then(toml::Value::as_str)
            .unwrap_or(dep_key.as_str());
        if actual_pkg == "no-panic" {
            keys.insert(dep_key.clone());
        }
    }
    keys
}

fn collect_member_no_panic_aliases(
    manifest: &toml::Value,
    ws_no_panic_keys: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut tables = Vec::new();
    if let Some(deps) = manifest.get("dependencies").and_then(toml::Value::as_table) {
        tables.push(deps);
    }
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        tables.extend(
            targets
                .values()
                .filter_map(|cfg| cfg.get("dependencies").and_then(toml::Value::as_table)),
        );
    }
    let mut aliases = BTreeSet::new();
    for (dep_key, spec) in tables.into_iter().flatten() {
        if is_dep_no_panic(dep_key, spec, ws_no_panic_keys) {
            aliases.insert(dep_key.replace('-', "_"));
        }
    }
    aliases
}

fn is_dep_no_panic(
    dep_key: &str,
    spec: &toml::Value,
    ws_no_panic_keys: &BTreeSet<String>,
) -> bool {
    let Some(table) = spec.as_table() else {
        return dep_key == "no-panic";
    };
    if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
        return ws_no_panic_keys.contains(dep_key);
    }
    let actual_pkg = table
        .get("package")
        .and_then(toml::Value::as_str)
        .unwrap_or(dep_key);
    actual_pkg == "no-panic"
}

fn check_target_no_panic_attrs(
    root: &Path,
    target: &NoPanicTarget<'_>,
    is_bin_only: bool,
    findings: &mut Vec<Finding>,
) {
    let initial_files = collect_member_non_test_src_files(&target.member.dir);
    let mut state = NoPanicScanState {
        root,
        visited: BTreeSet::new(),
        queue: VecDeque::new(),
        no_panic_count: 0,
        is_bin_only,
        aliases: &target.aliases,
        findings,
    };
    for file in initial_files {
        if insert_canon_unique(&mut state.visited, &file) {
            state.queue.push_back(file);
        }
    }

    while let Some(path) = state.queue.pop_front() {
        scan_src_file_for_no_panic(&mut state, target.member, &path);
    }

    if state.no_panic_count == 0 {
        state.findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!(
                    "target crate `{}` has zero unconditional non-dummy `#[no_panic]` functions in non-test `src/`",
                    target.member.pkg_name
                ),
                "annotate reachable public (or non-dummy binary) panic-free functions in `src/` with `#[no_panic]`",
            )
            .with_file(target.member.rel_manifest.clone()),
        );
    }
}

fn collect_member_non_test_src_files(member_dir: &Path) -> BTreeSet<PathBuf> {
    let mut files = BTreeSet::new();
    let src_dir = member_dir.join("src");
    if !src_dir.is_dir() {
        return files;
    }
    let walker = WalkDir::new(src_dir)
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
            && !is_test_rs_path(member_dir, entry.path())
        {
            files.insert(entry.path().to_path_buf());
        }
    }
    files
}

fn scan_src_file_for_no_panic(
    state: &mut NoPanicScanState<'_>,
    target: &MemberPackage,
    path: &Path,
) {
    let rel_file = display_rel_path(state.root, path);
    let Ok(source) = fs::read_to_string(path) else {
        state.findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!("could not read source file `{rel_file}`"),
                "ensure the source file is readable UTF-8",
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
                    "SR-H-NO-PANIC",
                    format!("failed to parse source file `{rel_file}`: {err}"),
                    "fix the Rust syntax error in the source file",
                )
                .with_file(rel_file)
                .with_span(line, col),
            );
            return;
        }
    };

    for inc in collect_rs_includes(&syntax, true) {
        if inc.blocked_by_cfg {
            continue;
        }
        if let Some(resolved) = resolve_include_target(path, &target.dir, &inc)
            && !is_test_rs_path(&target.dir, &resolved)
            && insert_canon_unique(&mut state.visited, &resolved)
        {
            state.queue.push_back(resolved);
        }
    }

    let ast_in = NoPanicAstInput {
        rel_file: &rel_file,
        syntax: &syntax,
        aliases: state.aliases,
        is_bin_only: state.is_bin_only,
    };
    let count = inspect_no_panic_ast(&ast_in, state.findings);
    state.no_panic_count = state.no_panic_count.saturating_add(count);
}

fn query_target_kinds(root: &Path, env: &ScrubbedEnv) -> BTreeMap<String, TargetBuildKind> {
    let mut kinds = BTreeMap::new();
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args(["metadata", "--no-deps", "--format-version", "1"]);
    env.apply_to_command(&mut cmd);

    let Ok(output) = cmd.output() else {
        return kinds;
    };
    if !output.status.success() {
        return kinds;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else {
        return kinds;
    };
    let Some(packages) = val.get("packages").and_then(serde_json::Value::as_array) else {
        return kinds;
    };
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        kinds.insert(name.to_owned(), classify_package_targets(pkg));
    }
    kinds
}

fn classify_package_targets(pkg: &serde_json::Value) -> TargetBuildKind {
    let Some(targets) = pkg.get("targets").and_then(serde_json::Value::as_array) else {
        return TargetBuildKind::MixedOrOther;
    };
    let mut has_lib = false;
    let mut has_bin = false;
    for kind_str in targets
        .iter()
        .filter_map(|target| target.get("kind").and_then(serde_json::Value::as_array))
        .flatten()
        .filter_map(serde_json::Value::as_str)
    {
        if kind_str == "bin" {
            has_bin = true;
        } else if matches!(
            kind_str,
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
        ) {
            has_lib = true;
        }
    }
    match (has_lib, has_bin) {
        (true, false) => TargetBuildKind::LibOnly,
        (false, true) => TargetBuildKind::BinsOnly,
        (true, true) | (false, false) => TargetBuildKind::MixedOrOther,
    }
}

fn run_release_no_panic_build(
    ctx: &mut ReleaseBuildCtx<'_>,
    target: &MemberPackage,
    kind: TargetBuildKind,
) {
    if matches!(kind, TargetBuildKind::LibOnly | TargetBuildKind::MixedOrOther) {
        let args = [
            "build", "--release", "-p", &target.pkg_name, "--lib", "--all-features",
            "--config", "profile.release.panic=\"unwind\"",
        ];
        run_cargo_release_cmd(ctx, target, &args);
    }
    let test_args = [
        "test", "--release", "--no-run", "-p", &target.pkg_name, "--all-features",
        "--config", "profile.release.panic=\"unwind\"",
    ];
    run_cargo_release_cmd(ctx, target, &test_args);
    if matches!(kind, TargetBuildKind::BinsOnly | TargetBuildKind::MixedOrOther) {
        run_cargo_release_cmd(
            ctx,
            target,
            &[
                "build",
                "--release",
                "-p",
                &target.pkg_name,
                "--bins",
                "--all-features",
                "--config",
                "profile.release.panic=\"unwind\"",
            ],
        );
    }
}

fn run_cargo_release_cmd(ctx: &mut ReleaseBuildCtx<'_>, target: &MemberPackage, args: &[&str]) {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(ctx.root).args(args);
    ctx.env.apply_to_command(&mut cmd);
    let label = format!("cargo {}", args.join(" "));
    match cmd.output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let snippet = truncate_snippet(&out.stdout, &out.stderr);
            ctx.findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!("`{label}` failed `no-panic` linker gate: {snippet}"),
                    "eliminate reachable panic paths in `#[no_panic]` functions so release linking succeeds",
                )
                .with_file(target.rel_manifest.clone()),
            );
        }
        Err(err) => {
            ctx.findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!("failed to invoke `{label}`: {err}"),
                    "ensure cargo and the Rust toolchain are available on PATH",
                )
                .with_file(target.rel_manifest.clone()),
            );
        }
    }
}
