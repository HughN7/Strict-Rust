use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use syn::visit::{self, Visit};
use syn::{Attribute, UseTree, Visibility};

use crate::output::Finding;

use super::{has_cfg_test_attr, item_attrs, path_segments_string};

pub(super) fn validate_release_profiles(root: &Path, findings: &mut Vec<Finding>) {
    validate_profiles_in_file(root, "Cargo.toml", findings);
    validate_profiles_in_file(root, ".cargo/config.toml", findings);
    validate_profiles_in_file(root, ".cargo/config", findings);
    validate_cargo_config_rustflags(root, ".cargo/config.toml", findings);
    validate_cargo_config_rustflags(root, ".cargo/config", findings);
}

fn validate_profiles_in_file(root: &Path, rel_file: &str, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(root.join(rel_file)) else {
        return;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    let Some(profile) = parsed.get("profile").and_then(toml::Value::as_table) else {
        return;
    };
    for section in ["release", "bench"] {
        let Some(tbl) = profile.get(section).and_then(toml::Value::as_table) else {
            continue;
        };
        check_single_release_profile(rel_file, section, tbl, findings);
        check_profile_overrides(rel_file, section, tbl, findings);
    }
}

fn check_profile_overrides(
    rel_file: &str,
    section: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    findings: &mut Vec<Finding>,
) {
    if let Some(inherits) = tbl.get("inherits").and_then(toml::Value::as_str)
        && matches!(inherits, "dev" | "test")
    {
        findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!("[profile.{section}] inherits `{inherits}`, which disables release optimizations for `no-panic`"),
                "remove `inherits = \"dev\"`/`\"test\"` from [profile.release]/[profile.bench]",
            )
            .with_file(rel_file.to_owned()),
        );
    }
    if let Some(build_ov) = tbl.get("build-override").and_then(toml::Value::as_table) {
        check_single_release_profile(rel_file, &format!("{section}.build-override"), build_ov, findings);
    }
    let Some(pkgs) = tbl.get("package").and_then(toml::Value::as_table) else {
        return;
    };
    for (pkg_name, spec) in pkgs {
        if let Some(pkg_tbl) = spec.as_table() {
            check_single_release_profile(
                rel_file,
                &format!("{section}.package.{pkg_name}"),
                pkg_tbl,
                findings,
            );
        }
    }
}

fn validate_cargo_config_rustflags(root: &Path, rel_file: &str, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(root.join(rel_file)) else {
        return;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    let mut flag_lists = Vec::new();
    if let Some(rf) = parsed.get("build").and_then(|tbl| tbl.get("rustflags")) {
        flag_lists.push(rf);
    }
    if let Some(targets) = parsed.get("target").and_then(toml::Value::as_table) {
        flag_lists.extend(targets.values().filter_map(|cfg| cfg.get("rustflags")));
    }
    for val in flag_lists {
        let joined = match val {
            toml::Value::String(text) => text.clone(),
            toml::Value::Array(items) => items
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            toml::Value::Integer(_)
            | toml::Value::Float(_)
            | toml::Value::Boolean(_)
            | toml::Value::Datetime(_)
            | toml::Value::Table(_) => continue,
        };
        if rustflags_weakens_no_panic(&joined) {
            findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!("{rel_file} rustflags override weakens `no-panic` release guarantees: `{joined}`"),
                    "remove debug-assertions/opt-level=0/panic=abort overrides from cargo config rustflags",
                )
                .with_file(rel_file.to_owned()),
            );
        }
    }
    super::validate_cargo_config_env(rel_file, &parsed, findings);
}

fn rustflags_weakens_no_panic(joined: &str) -> bool {
    let tokens: Vec<&str> = joined.split_whitespace().collect();
    for (idx, raw) in tokens.iter().enumerate() {
        let flag = raw
            .strip_prefix("-C")
            .filter(|rest| !rest.is_empty())
            .or_else(|| {
                let prev = idx.checked_sub(1).and_then(|pos| tokens.get(pos))?;
                (*prev == "-C").then_some(*raw)
            })
            .unwrap_or(*raw);
        let lower = flag.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "opt-level=0"
                | "panic=abort"
                | "debug-assertions"
                | "debug-assertions=yes"
                | "debug-assertions=true"
                | "debug-assertions=y"
                | "debug-assertions=1"
                | "debug-assertions=on"
        ) {
            return true;
        }
    }
    false
}

fn check_single_release_profile(
    rel_file: &str,
    section: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    findings: &mut Vec<Finding>,
) {
    if tbl.get("panic").and_then(toml::Value::as_str) == Some("abort") {
        findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!("[profile.{section}] sets `panic = \"abort\"`, which disables `no-panic` linker verification"),
                "remove `panic = \"abort\"` or set `panic = \"unwind\"` for release/bench profiles",
            )
            .with_file(rel_file.to_owned()),
        );
    }
    let opt_is_zero = match tbl.get("opt-level") {
        Some(toml::Value::Integer(0)) => true,
        Some(toml::Value::String(val)) if val == "0" => true,
        _ => false,
    };
    if opt_is_zero {
        findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!("[profile.{section}] sets `opt-level = 0`, which breaks `no-panic` dead-code elimination"),
                "use release optimizations (`opt-level >= 1` or default) for `no-panic`",
            )
            .with_file(rel_file.to_owned()),
        );
    }
    if tbl.get("debug-assertions").and_then(toml::Value::as_bool) == Some(true) {
        findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!("[profile.{section}] sets `debug-assertions = true`, which can hide release-only panic behavior"),
                "remove `debug-assertions = true` from [profile.release] / [profile.bench]",
            )
            .with_file(rel_file.to_owned()),
        );
    }
}

pub(super) struct NoPanicAstInput<'a> {
    pub rel_file: &'a str,
    pub syntax: &'a syn::File,
    pub aliases: &'a BTreeSet<String>,
    pub is_bin_only: bool,
}

pub(super) fn inspect_no_panic_ast(
    input: &NoPanicAstInput<'_>,
    findings: &mut Vec<Finding>,
) -> usize {
    let bare_imported = file_imports_no_panic(input.syntax, input.aliases);
    let mut count: usize = 0;
    let mut visitor = NoPanicVisitor {
        rel_file: input.rel_file,
        aliases: input.aliases,
        bare_imported,
        is_bin_only: input.is_bin_only,
        cfg_guarded_depth: 0,
        generic_impl_depth: 0,
        count: &mut count,
        findings,
    };
    visitor.visit_file(input.syntax);
    count
}

fn file_imports_no_panic(syntax: &syn::File, aliases: &BTreeSet<String>) -> bool {
    let mut prefixed: Vec<(UseTree, Vec<String>)> = syntax
        .items
        .iter()
        .filter_map(extract_unconditional_use_tree)
        .map(|tree| (tree, Vec::new()))
        .collect();
    while let Some((tree, prefix)) = prefixed.pop() {
        if step_no_panic_use_tree(tree, prefix, aliases, &mut prefixed) {
            return true;
        }
    }
    false
}

fn extract_unconditional_use_tree(item: &syn::Item) -> Option<UseTree> {
    if let syn::Item::Use(use_item) = item
        && !has_any_cfg_attr(&use_item.attrs)
    {
        return Some(use_item.tree.clone());
    }
    None
}

fn step_no_panic_use_tree(
    tree: UseTree,
    mut prefix: Vec<String>,
    aliases: &BTreeSet<String>,
    prefixed: &mut Vec<(UseTree, Vec<String>)>,
) -> bool {
    let is_alias = prefix.len() == 1 && prefix.first().is_some_and(|seg| aliases.contains(seg));
    match tree {
        UseTree::Path(path_node) => {
            prefix.push(path_node.ident.to_string());
            prefixed.push((*path_node.tree, prefix));
            false
        }
        UseTree::Group(group) => {
            for item in group.items {
                prefixed.push((item, prefix.clone()));
            }
            false
        }
        UseTree::Name(name_node) => is_alias && name_node.ident == "no_panic",
        UseTree::Glob(_) => is_alias,
        UseTree::Rename(_) => false,
    }
}

struct NoPanicVisitor<'a> {
    rel_file: &'a str,
    aliases: &'a BTreeSet<String>,
    bare_imported: bool,
    is_bin_only: bool,
    cfg_guarded_depth: usize,
    generic_impl_depth: usize,
    count: &'a mut usize,
    findings: &'a mut Vec<Finding>,
}

impl<'ast> Visit<'ast> for NoPanicVisitor<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if has_cfg_test_attr(item_attrs(item)) {
            return;
        }
        let guarded = has_any_cfg_attr(item_attrs(item));
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        visit::visit_item(self, item);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_sub(1);
        }
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if let Some((_, alias)) = &node.rename {
            let alias_str = alias.to_string();
            let orig_str = node.ident.to_string();
            if (alias_str == "no_panic" || self.aliases.contains(&alias_str))
                && !self.aliases.contains(&orig_str)
            {
                self.findings.push(
                    Finding::error(
                        "SR-H-NO-PANIC",
                        "shadowing `no_panic` via `extern crate ... as ...` is forbidden",
                        "remove the shadowing `extern crate` alias",
                    )
                    .with_file(self.rel_file.to_owned()),
                );
            }
        }
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if use_tree_shadows_no_panic(&node.tree, self.aliases) {
            self.findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    "shadowing `no_panic` via `use ... as no_panic` or non-`no-panic` import is forbidden",
                    "remove the shadowing `no_panic` import",
                )
                .with_file(self.rel_file.to_owned()),
            );
        }
        visit::visit_item_use(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if node.ident == "no_panic" {
            self.findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    "local `mod no_panic` shadows the `no-panic` crate and is forbidden",
                    "remove the shadowing `mod no_panic` definition",
                )
                .with_file(self.rel_file.to_owned()),
            );
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let is_generic = !node.generics.params.is_empty();
        if is_generic {
            self.generic_impl_depth = self.generic_impl_depth.saturating_add(1);
        }
        visit::visit_item_impl(self, node);
        if is_generic {
            self.generic_impl_depth = self.generic_impl_depth.saturating_sub(1);
        }
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        self.generic_impl_depth = self.generic_impl_depth.saturating_add(1);
        visit::visit_item_trait(self, node);
        self.generic_impl_depth = self.generic_impl_depth.saturating_sub(1);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.check_candidate_fn(&node.attrs, &node.vis, &node.sig, &node.block);
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let guarded = has_any_cfg_attr(&node.attrs);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        self.check_candidate_fn(&node.attrs, &node.vis, &node.sig, &node.block);
        visit::visit_impl_item_fn(self, node);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_sub(1);
        }
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        let guarded = has_any_cfg_attr(&node.attrs);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        visit::visit_trait_item_fn(self, node);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_sub(1);
        }
    }
}

impl NoPanicVisitor<'_> {
    fn check_candidate_fn(
        &mut self,
        attrs: &[Attribute],
        vis: &Visibility,
        sig: &syn::Signature,
        block: &syn::Block,
    ) {
        if self.cfg_guarded_depth > 0
            || self.generic_impl_depth > 0
            || has_any_cfg_attr(attrs)
            || !has_verified_no_panic_attr(attrs, self.aliases, self.bare_imported)
        {
            return;
        }
        if !sig.generics.params.is_empty() {
            return;
        }
        if block_has_cfg_or_cfg_macro(block) {
            self.findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!("`#[no_panic]` function `{}` contains `#[cfg]`/`#[cfg_attr]`/`cfg!(...)`, which can hide release-only panics", sig.ident),
                    "remove conditional compilation inside `#[no_panic]` function bodies",
                )
                .with_file(self.rel_file.to_owned()),
            );
            return;
        }
        if is_eligible_no_panic_fn(vis, &sig.ident.to_string(), block, self.is_bin_only) {
            *self.count = self.count.saturating_add(1);
        }
    }
}

fn use_tree_shadows_no_panic(root: &UseTree, aliases: &BTreeSet<String>) -> bool {
    let mut stack = vec![(root, Vec::<String>::new())];
    while let Some((tree, prefix)) = stack.pop() {
        if step_shadow_use_tree(tree, prefix, aliases, &mut stack) {
            return true;
        }
    }
    false
}

fn step_shadow_use_tree<'a>(
    tree: &'a UseTree,
    mut prefix: Vec<String>,
    aliases: &BTreeSet<String>,
    stack: &mut Vec<(&'a UseTree, Vec<String>)>,
) -> bool {
    let is_real_alias =
        prefix.len() == 1 && prefix.first().is_some_and(|seg| aliases.contains(seg));
    match tree {
        UseTree::Path(node) => {
            prefix.push(node.ident.to_string());
            stack.push((&node.tree, prefix));
            false
        }
        UseTree::Group(group) => {
            stack.extend(group.items.iter().map(|item| (item, prefix.clone())));
            false
        }
        UseTree::Rename(node) => {
            let rename = node.rename.to_string();
            (rename == "no_panic" && !(is_real_alias && node.ident == "no_panic"))
                || (aliases.contains(&rename) && !is_real_alias)
        }
        UseTree::Name(node) => node.ident == "no_panic" && !is_real_alias,
        UseTree::Glob(_) => false,
    }
}

fn block_has_cfg_or_cfg_macro(block: &syn::Block) -> bool {
    struct CfgFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for CfgFinder {
        fn visit_attribute(&mut self, node: &'ast Attribute) {
            let path = path_segments_string(node.path());
            if path == "cfg" || path == "cfg_attr" {
                self.found = true;
            }
            visit::visit_attribute(self, node);
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if node
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "cfg")
            {
                self.found = true;
            }
            visit::visit_macro(self, node);
        }
    }

    let mut finder = CfgFinder { found: false };
    finder.visit_block(block);
    finder.found
}

fn is_eligible_no_panic_fn(
    vis: &Visibility,
    name: &str,
    block: &syn::Block,
    is_bin_only: bool,
) -> bool {
    if block.stmts.is_empty() || name.starts_with('_') {
        return false;
    }
    matches!(vis, Visibility::Public(_)) || is_bin_only
}

fn has_any_cfg_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let path = path_segments_string(attr.path());
        path == "cfg" || path == "cfg_attr"
    })
}

fn has_verified_no_panic_attr(
    attrs: &[Attribute],
    aliases: &BTreeSet<String>,
    bare_imported: bool,
) -> bool {
    attrs.iter().any(|attr| {
        let path = path_segments_string(attr.path());
        if path == "no_panic" {
            return bare_imported;
        }
        aliases
            .iter()
            .any(|alias| path == format!("{alias}::no_panic"))
    })
}
