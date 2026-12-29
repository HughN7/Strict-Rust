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
    BoleroAstInput, BoleroDiscovery, BoleroTargetKind, DiscoveredHarness, inspect_bolero_ast,
};
use super::{
    HardenedGateReq, MemberPackage, bolero_output_proves_execution, collect_rs_includes,
    display_rel_path, resolve_include_target, truncate_snippet,
    verify_lock_package_is_crates_io,
};

struct BoleroQueueItem<'a> {
    member: &'a MemberPackage,
    path: PathBuf,
    target: BoleroTargetKind,
    blocked_by_cfg: bool,
}

struct BoleroScanState<'a> {
    root: &'a Path,
    ws_bolero_keys: BTreeSet<String>,
    visited: BTreeSet<(PathBuf, BoleroTargetKind, bool)>,
    queue: VecDeque<BoleroQueueItem<'a>>,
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
    enqueue_member_test_files(req.root, req.env, req.members, &mut state);
    while let Some(item) = state.queue.pop_front() {
        scan_bolero_file(&mut state, item);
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
    if let Err(reason) = verify_lock_package_is_crates_io(root, "bolero") {
        findings.push(
            Finding::error(
                "SR-H-BOLERO",
                reason,
                "use the vetted crates.io `bolero` release and remove local/git overrides",
            )
            .with_file("Cargo.lock"),
        );
    }
}

fn enqueue_member_test_files<'a>(
    root: &Path,
    env: &ScrubbedEnv,
    members: &'a [MemberPackage],
    state: &mut BoleroScanState<'a>,
) {
    let meta_roots = query_bolero_target_roots(root, env);
    for member in members {
        let Some(roots) = meta_roots.get(&member.pkg_name) else {
            enqueue_single_member_default_roots(member, state);
            continue;
        };
        queue_unique_member_roots(member, roots, state);
    }
}

fn query_bolero_target_roots(
    root: &Path,
    env: &ScrubbedEnv,
) -> std::collections::BTreeMap<String, Vec<(PathBuf, BoleroTargetKind)>> {
    let mut map = std::collections::BTreeMap::new();
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args(["metadata", "--offline", "--no-deps", "--format-version", "1"]);
    env.apply_to_command(&mut cmd);
    let Ok(output) = cmd.output() else { return map };
    if !output.status.success() { return map; }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else { return map };
    let Some(packages) = val.get("packages").and_then(serde_json::Value::as_array) else { return map };
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(serde_json::Value::as_str) else { continue };
        let Some(targets) = pkg.get("targets").and_then(serde_json::Value::as_array) else { continue };
        let paths = targets.iter().filter_map(classify_testable_target).collect();
        map.insert(name.to_owned(), paths);
    }
    map
}

fn classify_testable_target(target: &serde_json::Value) -> Option<(PathBuf, BoleroTargetKind)> {
    let src_path = PathBuf::from(target.get("src_path").and_then(serde_json::Value::as_str)?);
    let tgt_name = target.get("name").and_then(serde_json::Value::as_str);
    let kinds = target.get("kind").and_then(serde_json::Value::as_array)?;
    for kind in kinds.iter().filter_map(serde_json::Value::as_str) {
        if kind == "test" {
            return Some((src_path, tgt_name.map_or(BoleroTargetKind::Any, |target_name| BoleroTargetKind::Test(target_name.to_owned()))));
        }
        if kind == "bin" {
            return Some((src_path, tgt_name.map_or(BoleroTargetKind::Any, |target_name| BoleroTargetKind::Bin(target_name.to_owned()))));
        }
        if matches!(kind, "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro") {
            return Some((src_path, BoleroTargetKind::Lib));
        }
    }
    None
}

fn enqueue_single_member_default_roots<'a>(
    member: &'a MemberPackage,
    state: &mut BoleroScanState<'a>,
) {
    let mut roots = vec![
        (member.dir.join("src/lib.rs"), BoleroTargetKind::Lib),
        (member.dir.join("src/main.rs"), BoleroTargetKind::Bin(member.pkg_name.clone())),
    ];
    let tests_dir = member.dir.join("tests");
    if tests_dir.is_dir() {
        roots.extend(collect_direct_rs_files(&tests_dir).into_iter().map(|path| {
            let kind = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .map_or(BoleroTargetKind::Any, |stem| BoleroTargetKind::Test(stem.to_owned()));
            (path, kind)
        }));
    }
    queue_unique_member_roots(member, &roots, state);
}

fn queue_unique_member_roots<'a>(
    member: &'a MemberPackage,
    roots: &[(PathBuf, BoleroTargetKind)],
    state: &mut BoleroScanState<'a>,
) {
    for (target_root, kind) in roots {
        if !target_root.is_file() { continue; }
        let key = match fs::canonicalize(target_root) { Ok(canon) => canon, Err(_) => target_root.clone() };
        if state.visited.insert((key, kind.clone(), false)) {
            state.queue.push_back(BoleroQueueItem { member, path: target_root.clone(), target: kind.clone(), blocked_by_cfg: false });
        }
    }
}

fn collect_direct_rs_files(tests_dir: &Path) -> Vec<PathBuf> {
    WalkDir::new(tests_dir)
        .follow_links(false)
        .max_depth(2)
        .into_iter()
        .flatten()
        .filter(|entry| {
            entry.file_type().is_file()
                && !entry.file_type().is_symlink()
                && entry.path().extension().and_then(|ext| ext.to_str()) == Some("rs")
        })
        .map(|entry| entry.path().to_path_buf())
        .collect()
}

fn scan_bolero_file<'a>(state: &mut BoleroScanState<'a>, item: BoleroQueueItem<'a>) {
    let BoleroQueueItem { member, path, target, blocked_by_cfg } = item;
    let rel_file = display_rel_path(state.root, &path);
    let Ok(source) = fs::read_to_string(&path) else {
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
        let Some(resolved) = resolve_include_target(&path, &member.dir, &inc) else {
            continue;
        };
        let child_blocked = blocked_by_cfg || inc.blocked_by_cfg;
        let key = match fs::canonicalize(&resolved) {
            Ok(canon) => canon,
            Err(_) => resolved.clone(),
        };
        if state.visited.insert((key, target.clone(), child_blocked)) {
            state.queue.push_back(BoleroQueueItem { member, path: resolved, target: target.clone(), blocked_by_cfg: child_blocked });
        }
    }

    let has_dep = member_has_bolero_dep(&member.manifest, &state.ws_bolero_keys);
    let input = BoleroAstInput {
        pkg_name: &member.pkg_name,
        rel_file: &rel_file,
        has_bolero_dep: has_dep,
        file_mod: file_module_prefix(&path),
        initial_blocked: blocked_by_cfg,
        target: &target,
        syntax: &syntax,
    };
    inspect_bolero_ast(input, &mut state.discovery, &mut state.findings);
}

fn member_has_bolero_dep(
    manifest: &toml::Value,
    ws_bolero_keys: &BTreeSet<String>,
) -> bool {
    let mut tables = Vec::new();
    push_dep_tables(manifest, &mut tables);
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for cfg in targets.values() {
            push_dep_tables(cfg, &mut tables);
        }
    }
    tables
        .into_iter()
        .flatten()
        .any(|(dep_key, spec)| is_bolero_dep_spec(dep_key, spec, ws_bolero_keys))
}

fn push_dep_tables<'a>(
    root: &'a toml::Value,
    tables: &mut Vec<&'a toml::map::Map<String, toml::Value>>,
) {
    for section in ["dependencies", "dev-dependencies"] {
        if let Some(table) = root.get(section).and_then(toml::Value::as_table) {
            tables.push(table);
        }
    }
}

fn is_bolero_dep_spec(
    dep_key: &str,
    spec: &toml::Value,
    ws_bolero_keys: &BTreeSet<String>,
) -> bool {
    let Some(table) = spec.as_table() else {
        return dep_key == "bolero";
    };
    if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
        return ws_bolero_keys.contains(dep_key);
    }
    table
        .get("package")
        .and_then(toml::Value::as_str)
        .unwrap_or(dep_key)
        == "bolero"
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

const BOLERO_TEST_FLAGS: &[&str] = &["bolero", "test", "--sanitizer", "NONE", "--runs", "1000"];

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
        let mut args = BOLERO_TEST_FLAGS.to_vec();
        args.extend(["-p", harness.pkg_name.as_str()]);
        push_target_args(&mut args, &harness.target);
        args.push(harness.fn_name.as_str());
        let label = format!("cargo {}", args.join(" "));
        run_single_bolero_cmd(ctx, &args, &label);
    }
}

fn run_explicit_bolero_target(
    ctx: &mut BoleroRunCtx<'_>,
    target: &str,
    discovered: &BTreeSet<DiscoveredHarness>,
) {
    let mut args = BOLERO_TEST_FLAGS.to_vec();
    if let Some(harness) = discovered.iter().find(|item| harness_matches_target(item, target)) {
        args.extend(["-p", harness.pkg_name.as_str()]);
        push_target_args(&mut args, &harness.target);
    }
    args.push(target);
    let label = format!("cargo {}", args.join(" "));
    run_single_bolero_cmd(ctx, &args, &label);
}

fn push_target_args<'a>(args: &mut Vec<&'a str>, target: &'a BoleroTargetKind) {
    match target {
        BoleroTargetKind::Lib => args.push("--lib"),
        BoleroTargetKind::Test(name) => args.extend(["--test", name.as_str()]),
        BoleroTargetKind::Bin(name) => args.extend(["--bin", name.as_str()]),
        BoleroTargetKind::Any => {}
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

fn collect_workspace_bolero_keys(root: &Path) -> BTreeSet<String> {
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
        let actual = spec
            .as_table()
            .and_then(|tbl| tbl.get("package"))
            .and_then(toml::Value::as_str)
            .unwrap_or(dep_key.as_str());
        if actual == "bolero" {
            keys.insert(dep_key.clone());
        }
    }
    keys
}
