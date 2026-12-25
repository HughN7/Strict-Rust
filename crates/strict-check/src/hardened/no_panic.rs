use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use syn::Attribute;
use syn::visit::{self, Visit};
use walkdir::WalkDir;

use crate::config::StrictRustConfig;
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;
use crate::scanner::span_pos;

use super::{
    MemberPackage, collect_rs_includes, display_rel_path, has_cfg_test_attr, insert_canon_unique,
    is_test_rs_path, item_attrs, path_segments_string, resolve_include_target, truncate_snippet,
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
    aliases: &'a BTreeSet<String>,
    findings: &'a mut Vec<Finding>,
}

struct ReleaseBuildCtx<'a> {
    root: &'a Path,
    env: &'a ScrubbedEnv,
    findings: &'a mut Vec<Finding>,
}

pub(super) fn check_no_panic_gate(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
    members: &[MemberPackage],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let ws_no_panic_keys = collect_workspace_no_panic_keys(root);
    let targets = if !config.hardened.no_panic_crates.is_empty() {
        select_configured_no_panic_crates(
            &config.hardened.no_panic_crates,
            members,
            &ws_no_panic_keys,
            &mut findings,
        )
    } else {
        auto_detect_no_panic_crates(members, &ws_no_panic_keys)
    };

    if targets.is_empty() {
        if findings.is_empty() {
            emit_unconfigured_no_panic(config.hardened.require_no_panic, &mut findings);
        }
        return findings;
    }

    for target in &targets {
        check_target_no_panic_attrs(root, target, &mut findings);
    }

    if !findings.is_empty() {
        return findings;
    }

    let target_kinds = query_target_kinds(root, env);
    let mut build_ctx = ReleaseBuildCtx {
        root,
        env,
        findings: &mut findings,
    };
    for target in &targets {
        let kind = target_kinds
            .get(&target.member.pkg_name)
            .copied()
            .unwrap_or(TargetBuildKind::MixedOrOther);
        run_release_no_panic_build(&mut build_ctx, target.member, kind);
    }

    findings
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
        if seen.insert(crate_name.as_str()) {
            let mut aliases = collect_member_no_panic_aliases(&member.manifest, ws_no_panic_keys);
            aliases.insert(String::from("no_panic"));
            selected.push(NoPanicTarget { member, aliases });
        }
    }
    selected
}

fn emit_unconfigured_no_panic(require_no_panic: bool, findings: &mut Vec<Finding>) {
    if require_no_panic {
        findings.push(Finding::error(
            "SR-H-NO-PANIC",
            "`no-panic` is not configured in member `Cargo.toml` or `[hardened].no_panic_crates`",
            "add `no-panic` to a crate's `[dependencies]` (or set `[hardened].no_panic_crates`) and annotate panic-free functions with `#[no_panic]`",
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
    findings: &mut Vec<Finding>,
) {
    let initial_files = collect_member_non_test_src_files(&target.member.dir);
    let mut state = NoPanicScanState {
        root,
        visited: BTreeSet::new(),
        queue: VecDeque::new(),
        no_panic_count: 0,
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
                    "target crate `{}` has zero `#[no_panic]` functions in non-test `src/`",
                    target.member.pkg_name
                ),
                "annotate panic-free functions in `src/` with `#[no_panic]` (or `#[no_panic::no_panic]`)",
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
        if let Some(resolved) = resolve_include_target(path, &target.dir, &inc)
            && !is_test_rs_path(&target.dir, &resolved)
            && insert_canon_unique(&mut state.visited, &resolved)
        {
            state.queue.push_back(resolved);
        }
    }

    let mut visitor = NoPanicVisitor {
        aliases: state.aliases,
        count: &mut state.no_panic_count,
    };
    visitor.visit_file(&syntax);
}

struct NoPanicVisitor<'a> {
    aliases: &'a BTreeSet<String>,
    count: &'a mut usize,
}

impl<'ast> Visit<'ast> for NoPanicVisitor<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if has_cfg_test_attr(item_attrs(item)) {
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        if has_no_panic_attr(&node.attrs, self.aliases) {
            *self.count = self.count.saturating_add(1);
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        if has_no_panic_attr(&node.attrs, self.aliases) {
            *self.count = self.count.saturating_add(1);
        }
        visit::visit_impl_item_fn(self, node);
    }
}

fn has_no_panic_attr(attrs: &[Attribute], aliases: &BTreeSet<String>) -> bool {
    attrs.iter().any(|attr| {
        let path = path_segments_string(attr.path());
        if matches!(path.as_str(), "no_panic" | "no_panic::no_panic") {
            return true;
        }
        aliases
            .iter()
            .any(|alias| path == format!("{alias}::no_panic"))
    })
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
    let mut cmd = Command::new("cargo");
    cmd.current_dir(ctx.root)
        .args(["build", "--release", "-p", &target.pkg_name]);
    match kind {
        TargetBuildKind::LibOnly => {
            cmd.arg("--lib");
        }
        TargetBuildKind::BinsOnly => {
            cmd.arg("--bins");
        }
        TargetBuildKind::MixedOrOther => {}
    }
    ctx.env.apply_to_command(&mut cmd);

    match cmd.output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let snippet = truncate_snippet(&out.stdout, &out.stderr);
            ctx.findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!(
                        "`cargo build --release -p {}` failed `no-panic` linker gate: {snippet}",
                        target.pkg_name
                    ),
                    "eliminate reachable panic paths in `#[no_panic]` functions so release linking succeeds",
                )
                .with_file(target.rel_manifest.clone()),
            );
        }
        Err(err) => {
            ctx.findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!(
                        "failed to invoke `cargo build --release -p {}`: {err}",
                        target.pkg_name
                    ),
                    "ensure cargo and the Rust toolchain are available on PATH",
                )
                .with_file(target.rel_manifest.clone()),
            );
        }
    }
}
