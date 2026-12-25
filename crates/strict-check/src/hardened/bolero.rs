use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use proc_macro2::Span;
use syn::visit::{self, Visit};
use syn::{Attribute, UseTree};
use walkdir::WalkDir;

use crate::config::{StrictRustConfig, normalize_rel_path};
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;
use crate::scanner::span_pos;

use super::{
    MemberPackage, collect_rs_includes, display_rel_path, insert_canon_unique, is_test_rs_path,
    path_segments_string, resolve_include_target, truncate_snippet,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DiscoveredHarness {
    pkg_name: String,
    mod_qualified: String,
    fn_name: String,
}

#[derive(Debug, Clone)]
struct OutsideTestLocation {
    rel_file: String,
    line: Option<u32>,
    col: Option<u32>,
}

#[derive(Default)]
struct BoleroDiscovery {
    harnesses: BTreeSet<DiscoveredHarness>,
    outside_test: Vec<OutsideTestLocation>,
}

struct BoleroScanState<'a> {
    root: &'a Path,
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

pub(super) fn check_bolero_gate(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
    members: &[MemberPackage],
) -> Vec<Finding> {
    let mut state = BoleroScanState {
        root,
        visited: BTreeSet::new(),
        queue: VecDeque::new(),
        discovery: BoleroDiscovery::default(),
        findings: Vec::new(),
    };
    enqueue_member_test_files(members, &mut state);
    while let Some((member, path)) = state.queue.pop_front() {
        scan_bolero_file(&mut state, member, &path);
    }

    let explicit_targets = &config.hardened.bolero_harnesses;
    record_discovery_errors(explicit_targets, &state.discovery, &mut state.findings);
    if !state.findings.is_empty() {
        return state.findings;
    }

    let mut run_ctx = BoleroRunCtx {
        root,
        env,
        findings: &mut state.findings,
    };
    match probe_cargo_bolero(root, env) {
        Ok(true) => {
            run_bolero_harnesses(&mut run_ctx, explicit_targets, &state.discovery.harnesses);
        }
        Ok(false) | Err(_) if config.hardened.require_bolero => {
            state.findings.push(Finding::error(
                "SR-H-BOLERO",
                "`cargo-bolero` is not installed and `[hardened].require_bolero = true`",
                "install `cargo-bolero` (`cargo install --locked cargo-bolero`) or set `require_bolero = false`",
            ));
        }
        Ok(false) | Err(_) => {
            state.findings.push(Finding::warn(
                "SR-H-BOLERO",
                "`cargo-bolero` is not installed; Bolero AST harness presence and nextest execution verified, fuzz-engine replay skipped",
                "install `cargo-bolero` to run fuzz-engine replay during `strict-check verify`",
            ));
        }
    }

    state.findings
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
            && normalize_rel_path(&member.dir, &resolved).is_some()
            && insert_canon_unique(&mut state.visited, &resolved)
        {
            state.queue.push_back((member, resolved));
        }
    }

    let imported_macros = collect_bolero_imported_macros(&syntax);
    let file_mod = file_module_prefix(path);
    let mut visitor = BoleroAstVisitor {
        pkg_name: &member.pkg_name,
        rel_file: &rel_file,
        imported_macros: &imported_macros,
        mod_stack: file_mod.into_iter().collect(),
        current_test_fn: None,
        discovery: &mut state.discovery,
    };
    visitor.visit_file(&syntax);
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

    if discovery.harnesses.is_empty() && (discovery.outside_test.is_empty() || !explicit_targets.is_empty()) {
        findings.push(Finding::error(
            "SR-H-BOLERO",
            "hardened tier requires at least one Bolero unified property/fuzz harness (`bolero::check!` or `bolero::test!`), but none were found",
            "add a `#[test]` function using `bolero::check!` or `bolero::test!`",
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

fn harness_matches_target(harness: &DiscoveredHarness, target: &str) -> bool {
    let pkg_ident = harness.pkg_name.replace('-', "_");
    harness.fn_name == target
        || harness.mod_qualified == target
        || target == format!("{}::{}", harness.pkg_name, harness.fn_name)
        || target == format!("{pkg_ident}::{}", harness.fn_name)
        || target == format!("{pkg_ident}::{}", harness.mod_qualified)
}

fn collect_bolero_imported_macros(syntax: &syn::File) -> BTreeSet<String> {
    struct UseCollector {
        trees: Vec<UseTree>,
    }

    impl<'ast> Visit<'ast> for UseCollector {
        fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
            self.trees.push(node.tree.clone());
            visit::visit_item_use(self, node);
        }
    }

    let mut collector = UseCollector { trees: Vec::new() };
    collector.visit_file(syntax);

    let mut imported = BTreeSet::new();
    let mut stack: Vec<(UseTree, Vec<String>)> = collector
        .trees
        .into_iter()
        .map(|tree| (tree, Vec::new()))
        .collect();
    while let Some((tree, prefix)) = stack.pop() {
        process_use_tree_step(tree, prefix, &mut stack, &mut imported);
    }
    imported
}

fn process_use_tree_step(
    tree: UseTree,
    mut prefix: Vec<String>,
    stack: &mut Vec<(UseTree, Vec<String>)>,
    imported: &mut BTreeSet<String>,
) {
    let is_bolero = prefix.first().is_some_and(|seg| seg == "bolero") && prefix.len() == 1;
    match tree {
        UseTree::Path(path_node) => {
            prefix.push(path_node.ident.to_string());
            stack.push((*path_node.tree, prefix));
        }
        UseTree::Group(group) => {
            for item in group.items {
                stack.push((item, prefix.clone()));
            }
        }
        UseTree::Name(name_node) => {
            let name = name_node.ident.to_string();
            if is_bolero && (name == "check" || name == "test") {
                imported.insert(name);
            }
        }
        UseTree::Rename(rename_node) => {
            let orig = rename_node.ident.to_string();
            if is_bolero && (orig == "check" || orig == "test") {
                imported.insert(rename_node.rename.to_string());
            }
        }
        UseTree::Glob(_) => {
            if is_bolero {
                imported.insert(String::from("check"));
                imported.insert(String::from("test"));
            }
        }
    }
}

struct BoleroAstVisitor<'a> {
    pkg_name: &'a str,
    rel_file: &'a str,
    imported_macros: &'a BTreeSet<String>,
    mod_stack: Vec<String>,
    current_test_fn: Option<String>,
    discovery: &'a mut BoleroDiscovery,
}

impl<'ast> Visit<'ast> for BoleroAstVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.mod_stack.push(node.ident.to_string());
        visit::visit_item_mod(self, node);
        let _ = self.mod_stack.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let prev = self.current_test_fn.take();
        if has_test_attr(&node.attrs) {
            self.current_test_fn = Some(node.sig.ident.to_string());
        }
        visit::visit_item_fn(self, node);
        self.current_test_fn = prev;
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if !is_bolero_macro(&node.path, self.imported_macros) {
            visit::visit_macro(self, node);
            return;
        }
        if let Some(fn_name) = &self.current_test_fn {
            let mod_qualified = if self.mod_stack.is_empty() {
                fn_name.clone()
            } else {
                format!("{}::{fn_name}", self.mod_stack.join("::"))
            };
            self.discovery.harnesses.insert(DiscoveredHarness {
                pkg_name: self.pkg_name.to_owned(),
                mod_qualified,
                fn_name: fn_name.clone(),
            });
        } else {
            let span = node
                .path
                .segments
                .first()
                .map_or_else(Span::call_site, |seg| seg.ident.span());
            let (line, col) = span_pos(span);
            self.discovery.outside_test.push(OutsideTestLocation {
                rel_file: self.rel_file.to_owned(),
                line,
                col,
            });
        }
        visit::visit_macro(self, node);
    }
}

fn has_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let path = path_segments_string(attr.path());
        matches!(
            path.as_str(),
            "test" | "core::prelude::v1::test" | "std::prelude::v1::test"
        )
    })
}

fn is_bolero_macro(path: &syn::Path, imported_macros: &BTreeSet<String>) -> bool {
    let full = path_segments_string(path);
    if matches!(full.as_str(), "bolero::check" | "bolero::test") {
        return true;
    }
    path.leading_colon.is_none()
        && path.segments.len() == 1
        && imported_macros.contains(&full)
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
            run_single_bolero_cmd(
                ctx,
                &["bolero", "test", target],
                &format!("cargo bolero test {target}"),
            );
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

fn run_single_bolero_cmd(ctx: &mut BoleroRunCtx<'_>, args: &[&str], label: &str) {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(ctx.root).args(args);
    ctx.env.apply_to_command(&mut cmd);

    match cmd.output() {
        Ok(out) if out.status.success() => {}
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
