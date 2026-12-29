mod bolero;
mod bolero_ast;
mod no_panic;
mod no_panic_ast;
mod profiles;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::TokenTree;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, Lit};

use crate::config::{StrictRustConfig, discover_workspace_members, normalize_rel_path};
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;

pub(crate) use profiles::expr_attrs;

pub(super) const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[derive(Debug, Clone)]
pub struct HardenedSummary {
    pub bolero_status: &'static str,
    pub no_panic_status: &'static str,
    pub findings: Vec<Finding>,
}

pub(super) struct HardenedGateReq<'a> {
    pub root: &'a Path,
    pub config: &'a StrictRustConfig,
    pub env: &'a ScrubbedEnv,
    pub members: &'a [MemberPackage],
    pub ci: bool,
}

#[derive(Debug, Clone)]
pub(super) struct MemberPackage {
    pub pkg_name: String,
    pub dir: PathBuf,
    pub rel_manifest: String,
    pub manifest: toml::Value,
}

#[derive(Debug, Clone)]
pub(super) struct IncludedTarget {
    pub rel_path: PathBuf,
    pub is_mod_path: bool,
    pub blocked_by_cfg: bool,
}

#[must_use]
pub fn run_hardened_gates(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
    ci: bool,
) -> HardenedSummary {
    let mut findings = Vec::new();
    let members = collect_member_packages(root, &mut findings);
    let req = HardenedGateReq {
        root,
        config,
        env,
        members: &members,
        ci,
    };
    let (bolero_status, bolero_findings) = bolero::check_bolero_gate(&req);
    let (no_panic_status, no_panic_findings) = no_panic::check_no_panic_gate(&req);
    findings.extend(bolero_findings);
    findings.extend(no_panic_findings);
    HardenedSummary {
        bolero_status,
        no_panic_status,
        findings,
    }
}

pub(super) fn verify_lock_package_is_crates_io(root: &Path, pkg_name: &str) -> Result<(), String> {
    let content = fs::read_to_string(root.join("Cargo.lock"))
        .map_err(|err| format!("Cargo.lock could not be read: {err}"))?;
    let parsed = toml::from_str::<toml::Value>(&content)
        .map_err(|err| format!("Cargo.lock could not be parsed: {err}"))?;
    let packages = parsed
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| String::from("Cargo.lock missing `[[package]]` array"))?;
    let target_norm = pkg_name.replace('_', "-");
    let mut found = false;
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        if name.replace('_', "-") != target_norm {
            continue;
        }
        found = true;
        match pkg.get("source").and_then(toml::Value::as_str) {
            Some(source) if source == CRATES_IO_SOURCE => {}
            Some(other) => {
                return Err(format!(
                    "`{pkg_name}` entry in Cargo.lock must come from crates.io in --ci mode, got `{other}`"
                ));
            }
            None => {
                return Err(format!(
                    "`{pkg_name}` entry in Cargo.lock has no registry source (local path override forbidden in --ci mode)"
                ));
            }
        }
    }
    if !found {
        return Err(format!(
            "`{pkg_name}` is missing from Cargo.lock"
        ));
    }
    Ok(())
}

pub(super) fn collect_member_packages(
    root: &Path,
    findings: &mut Vec<Finding>,
) -> Vec<MemberPackage> {
    let member_dirs = match discover_workspace_members(root) {
        Ok(dirs) => dirs,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    format!("could not enumerate workspace members: {err}"),
                    "fix root Cargo.toml so hardened gates can inspect workspace members",
                )
                .with_file("Cargo.toml"),
            );
            return Vec::new();
        }
    };

    let mut packages = Vec::new();
    for dir in member_dirs {
        let manifest_path = dir.join("Cargo.toml");
        let rel_manifest = normalize_rel_path(root, &manifest_path)
            .unwrap_or_else(|| String::from("Cargo.toml"));
        let Ok(content) = fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(manifest) = toml::from_str::<toml::Value>(&content) else {
            continue;
        };
        let Some(pkg_name) = manifest
            .get("package")
            .and_then(|pkg| pkg.get("name"))
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };
        packages.push(MemberPackage {
            pkg_name,
            dir,
            rel_manifest,
            manifest,
        });
    }
    packages
}

pub(super) fn resolve_include_target(
    source_path: &Path,
    member_dir: &Path,
    target: &IncludedTarget,
) -> Option<PathBuf> {
    let parent = source_path.parent()?;
    let direct = parent.join(&target.rel_path);
    let candidate = if !target.is_mod_path || direct.exists() {
        direct
    } else if let Some(stem) = source_path.file_stem().and_then(|name| name.to_str())
        && !matches!(stem, "lib" | "main" | "mod")
        && parent.join(stem).join(&target.rel_path).exists()
    {
        parent.join(stem).join(&target.rel_path)
    } else {
        direct
    };

    if fs::symlink_metadata(&candidate).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return None;
    }
    let canon_member = fs::canonicalize(member_dir).ok()?;
    let canon_cand = fs::canonicalize(&candidate).ok()?;
    if !canon_cand.is_file() || !path_inside_dir(&canon_member, &canon_cand) {
        return None;
    }
    Some(canon_cand)
}

pub(super) fn path_inside_dir(dir: &Path, candidate: &Path) -> bool {
    let norm_dir = normalize_cmp_path(dir);
    let norm_cand = normalize_cmp_path(candidate);
    let trimmed = norm_dir.trim_end_matches('/');
    norm_cand == trimmed || norm_cand.starts_with(&format!("{trimmed}/"))
}

pub(super) fn collect_rs_includes(
    syntax: &syn::File,
    skip_cfg_test: bool,
) -> Vec<IncludedTarget> {
    let mut collector = IncludeCollector {
        skip_cfg_test,
        cfg_depth: 0,
        targets: Vec::new(),
    };
    collector.visit_file(syntax);
    collector.targets
}

struct IncludeCollector {
    skip_cfg_test: bool,
    cfg_depth: usize,
    targets: Vec<IncludedTarget>,
}

impl IncludeCollector {
    fn visit_guarded_node(&mut self, attrs: &[Attribute], inner: impl FnOnce(&mut Self)) {
        if self.skip_cfg_test && has_cfg_test_attr(attrs) {
            return;
        }
        let guarded = profiles::has_non_test_cfg_attr(attrs);
        if guarded {
            self.cfg_depth = self.cfg_depth.saturating_add(1);
        }
        inner(self);
        if guarded {
            self.cfg_depth = self.cfg_depth.saturating_sub(1);
        }
    }
}

impl<'ast> Visit<'ast> for IncludeCollector {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        self.visit_guarded_node(item_attrs(item), |this| visit::visit_item(this, item));
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if self.skip_cfg_test && has_cfg_test_attr(&node.attrs) { return; }
        let before = self.targets.len();
        profiles::collect_attr_included_targets(&node.attrs, self.cfg_depth > 0, &mut self.targets);
        if !self.skip_cfg_test && node.content.is_none() && self.targets.len() == before {
            let name = node.ident.to_string();
            let clean = name.strip_prefix("r#").unwrap_or(&name);
            let blocked = self.cfg_depth > 0;
            self.targets.push(IncludedTarget { rel_path: PathBuf::from(format!("{clean}.rs")), is_mod_path: true, blocked_by_cfg: blocked });
            self.targets.push(IncludedTarget { rel_path: PathBuf::from(format!("{clean}/mod.rs")), is_mod_path: true, blocked_by_cfg: blocked });
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        profiles::collect_macro_include_target(node, self.cfg_depth > 0, &mut self.targets);
        visit::visit_macro(self, node);
    }

    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        self.visit_guarded_node(profiles::expr_attrs(node), |this| {
            visit::visit_expr(this, node);
        });
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_arm(this, node));
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_local(this, node));
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_stmt_macro(this, node));
    }

    fn visit_impl_item_macro(&mut self, node: &'ast syn::ImplItemMacro) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_impl_item_macro(this, node));
    }

    fn visit_trait_item_macro(&mut self, node: &'ast syn::TraitItemMacro) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_trait_item_macro(this, node));
    }

    fn visit_foreign_item_macro(&mut self, node: &'ast syn::ForeignItemMacro) {
        self.visit_guarded_node(&node.attrs, |this| {
            visit::visit_foreign_item_macro(this, node);
        });
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_impl_item_fn(this, node));
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_impl_item_const(this, node));
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_trait_item_fn(this, node));
    }

    fn visit_trait_item_const(&mut self, node: &'ast syn::TraitItemConst) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_trait_item_const(this, node));
    }

    fn visit_field_value(&mut self, node: &'ast syn::FieldValue) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_field_value(this, node));
    }

    fn visit_variant(&mut self, node: &'ast syn::Variant) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_variant(this, node));
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_field(this, node));
    }

    fn visit_impl_item_type(&mut self, node: &'ast syn::ImplItemType) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_impl_item_type(this, node));
    }

    fn visit_trait_item_type(&mut self, node: &'ast syn::TraitItemType) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_trait_item_type(this, node));
    }

    fn visit_foreign_item_type(&mut self, node: &'ast syn::ForeignItemType) {
        self.visit_guarded_node(&node.attrs, |this| visit::visit_foreign_item_type(this, node));
    }
}

pub(super) fn has_cfg_test_attr(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        let syn::Meta::List(list) = &attr.meta else {
            continue;
        };
        if path_segments_string(&list.path) != "cfg" {
            continue;
        }
        let tokens: Vec<TokenTree> = list.tokens.clone().into_iter().collect();
        if let [TokenTree::Ident(ident)] = tokens.as_slice()
            && ident == "test"
        {
            return true;
        }
    }
    false
}

pub(super) fn is_const_false_cond(mut expr: &Expr) -> bool {
    while let Expr::Paren(paren) = expr {
        expr = &paren.expr;
    }
    if let Expr::Lit(expr_lit) = expr {
        return matches!(expr_lit.lit, Lit::Bool(ref b_lit) if !b_lit.value);
    }
    if let Expr::Binary(bin) = expr
        && matches!(bin.op, syn::BinOp::Eq(_))
    {
        return matches!(
            (eval_small_int(&bin.left), eval_small_int(&bin.right)),
            (Some(lv), Some(rv)) if lv != rv
        );
    }
    false
}

pub(super) fn is_zero_int_expr(expr: &Expr) -> bool {
    eval_small_int(expr) == Some(0)
}

pub(super) fn is_zero_duration_expr(expr: &Expr) -> bool {
    if let Expr::Path(ep) = expr {
        return path_segments_string(&ep.path).ends_with("Duration::ZERO");
    }
    if let Expr::Call(call) = expr {
        return call.args.first().is_some_and(is_zero_int_expr)
            && matches!(call.func.as_ref(), Expr::Path(ep) if path_segments_string(&ep.path).contains("Duration::from_"));
    }
    false
}

fn eval_small_int(mut expr: &Expr) -> Option<i128> {
    while let Expr::Paren(paren) = expr {
        expr = &paren.expr;
    }
    if let Expr::Lit(expr_lit) = expr {
        if let Lit::Int(int_lit) = &expr_lit.lit {
            return int_lit.base10_parse::<i128>().ok();
        }
        return None;
    }
    let Expr::Binary(bin) = expr else {
        return None;
    };
    if !matches!(bin.op, syn::BinOp::Sub(_)) {
        return None;
    }
    let (Expr::Lit(ll), Expr::Lit(rl)) = (unwrap_parens(&bin.left), unwrap_parens(&bin.right)) else {
        return None;
    };
    let (Lit::Int(li), Lit::Int(ri)) = (&ll.lit, &rl.lit) else {
        return None;
    };
    li.base10_parse::<i128>()
        .ok()?
        .checked_sub(ri.base10_parse::<i128>().ok()?)
}

fn unwrap_parens(mut expr: &Expr) -> &Expr {
    while let Expr::Paren(paren) = expr {
        expr = &paren.expr;
    }
    expr
}

pub(super) fn bolero_output_proves_execution(stdout: &[u8], stderr: &[u8]) -> bool {
    let combined = format!("{}\n{}", String::from_utf8_lossy(stdout), String::from_utf8_lossy(stderr));
    let (mut total_passed, mut total_ignored, mut total_fuzz_runs) = (0usize, 0usize, 0usize);
    for trimmed in combined.lines().map(str::trim) {
        if let Some(rest) = trimmed.strip_prefix("test result: ok.") {
            let (passed, ignored) = parse_test_result_counts(rest);
            total_passed = total_passed.saturating_add(passed);
            total_ignored = total_ignored.saturating_add(ignored);
        } else if let Some(runs) = parse_libfuzzer_done_runs(trimmed) {
            total_fuzz_runs = total_fuzz_runs.saturating_add(runs);
        }
    }
    (total_passed >= 1 || total_fuzz_runs >= 1) && total_ignored == 0
}

fn parse_test_result_counts(rest: &str) -> (usize, usize) {
    let parts: Vec<&str> = rest.split(|ch: char| ch.is_whitespace() || ch == ';' || ch == '.').filter(|tok| !tok.is_empty()).collect();
    let (mut passed, mut ignored) = (0usize, 0usize);
    for pair in parts.windows(2) {
        let (Some(num_str), Some(word)) = (pair.first(), pair.get(1)) else { continue };
        let Ok(val) = num_str.parse::<usize>() else { continue };
        if *word == "passed" { passed = passed.saturating_add(val); } else if *word == "ignored" { ignored = ignored.saturating_add(val); }
    }
    (passed, ignored)
}

fn parse_libfuzzer_done_runs(line: &str) -> Option<usize> {
    let mut parts = line.strip_prefix("Done ")?.split_whitespace();
    let count = parts.next()?.parse::<usize>().ok()?;
    if parts.next()? == "runs" && parts.next()? == "in" { Some(count) } else { None }
}

pub(super) fn path_segments_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|seg| {
            let raw = seg.ident.to_string();
            raw.strip_prefix("r#").unwrap_or(&raw).to_owned()
        })
        .collect::<Vec<_>>()
        .join("::")
}

pub(super) use crate::proof::display_rel_path;

pub(super) fn truncate_snippet(stdout: &[u8], stderr: &[u8]) -> String {
    let combined = format!("{}\n{}", String::from_utf8_lossy(stderr).trim(), String::from_utf8_lossy(stdout).trim());
    let trimmed = combined.trim();
    let total = trimmed.chars().count();
    if total <= 600 {
        return trimmed.to_owned();
    }
    let tail: String = trimmed.chars().skip(total.saturating_sub(600)).collect();
    format!("...{tail}")
}

pub(super) fn item_attrs(item: &syn::Item) -> &[Attribute] {
    match item {
        syn::Item::Const(node) => &node.attrs,
        syn::Item::Enum(node) => &node.attrs,
        syn::Item::ExternCrate(node) => &node.attrs,
        syn::Item::Fn(node) => &node.attrs,
        syn::Item::ForeignMod(node) => &node.attrs,
        syn::Item::Impl(node) => &node.attrs,
        syn::Item::Macro(node) => &node.attrs,
        syn::Item::Mod(node) => &node.attrs,
        syn::Item::Static(node) => &node.attrs,
        syn::Item::Struct(node) => &node.attrs,
        syn::Item::Trait(node) => &node.attrs,
        syn::Item::TraitAlias(node) => &node.attrs,
        syn::Item::Type(node) => &node.attrs,
        syn::Item::Union(node) => &node.attrs,
        syn::Item::Use(node) => &node.attrs,
        syn::Item::Verbatim(_) | _ => &[],
    }
}

pub(super) fn is_test_rs_path(member_dir: &Path, path: &Path) -> bool {
    let canon_dir = match fs::canonicalize(member_dir) {
        Ok(resolved) => resolved,
        Err(_) => member_dir.to_path_buf(),
    };
    let canon_path = match fs::canonicalize(path) {
        Ok(resolved) => resolved,
        Err(_) => path.to_path_buf(),
    };
    let norm_dir = normalize_cmp_path(&canon_dir);
    let norm_path = normalize_cmp_path(&canon_path);
    let prefix = format!("{}/", norm_dir.trim_end_matches('/'));
    let Some(rel) = norm_path.strip_prefix(&prefix) else {
        return false;
    };
    rel == "tests.rs"
        || rel.starts_with("tests/")
        || rel.ends_with("/tests.rs")
        || rel.contains("/tests/")
}

fn normalize_cmp_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let without_verbatim = if cfg!(windows) {
        raw.strip_prefix("\\\\?\\").unwrap_or(&raw)
    } else {
        &raw
    };
    let slashes = without_verbatim.replace('\\', "/");
    if cfg!(windows) {
        slashes.to_ascii_lowercase()
    } else {
        slashes
    }
}

pub(super) fn insert_canon_unique(visited: &mut BTreeSet<PathBuf>, path: &Path) -> bool {
    if let Ok(canon) = fs::canonicalize(path) {
        visited.insert(canon)
    } else {
        visited.insert(path.to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_test_rs_path_handles_mixed_verbatim_prefixes() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let member = tmp.path().join("crates/app");
        let tests_rs = member.join("src/tests.rs");
        let lib_rs = member.join("src/lib.rs");
        assert!(fs::create_dir_all(member.join("src")).is_ok());
        assert!(fs::write(&tests_rs, "").is_ok());
        assert!(fs::write(&lib_rs, "").is_ok());
        let canon_tests = fs::canonicalize(&tests_rs).unwrap_or(tests_rs);
        assert!(is_test_rs_path(&member, &canon_tests));
        assert!(!is_test_rs_path(&member, &lib_rs));
    }

    #[test]
    fn bolero_output_proves_execution_accepts_libtest_and_libfuzzer() {
        assert!(bolero_output_proves_execution(b"test result: ok. 1 passed; 0 failed; 0 ignored;\n", b""));
        assert!(bolero_output_proves_execution(b"", b"Done 1000 runs in 0 second(s)\n"));
        assert!(!bolero_output_proves_execution(b"", b"Done 0 runs in 0 second(s)\n"));
        assert!(!bolero_output_proves_execution(b"test result: ok. 0 passed; 0 failed; 0 ignored;\n", b""));
        assert!(!bolero_output_proves_execution(b"test result: ok. 1 passed; 0 failed; 1 ignored;\n", b""));
    }
}
