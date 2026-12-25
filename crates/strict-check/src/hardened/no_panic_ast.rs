use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use syn::visit::{self, Visit};
use syn::{Attribute, UseTree, Visibility};

use crate::output::Finding;

use super::{has_cfg_test_attr, item_attrs, path_segments_string};

pub(super) fn validate_release_profiles(root: &Path, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(root.join("Cargo.toml")) else {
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
        check_single_release_profile(section, tbl, findings);
    }
}

fn check_single_release_profile(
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
            .with_file("Cargo.toml"),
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
            .with_file("Cargo.toml"),
        );
    }
    if tbl.get("debug-assertions").and_then(toml::Value::as_bool) == Some(true) {
        findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!("[profile.{section}] sets `debug-assertions = true`, which can hide release-only panic behavior"),
                "remove `debug-assertions = true` from [profile.release] / [profile.bench]",
            )
            .with_file("Cargo.toml"),
        );
    }
}

pub(super) fn count_eligible_no_panic_fns(
    syntax: &syn::File,
    aliases: &BTreeSet<String>,
    is_bin_only: bool,
) -> usize {
    let bare_imported = file_imports_no_panic(syntax, aliases);
    let mut count: usize = 0;
    let mut visitor = NoPanicVisitor {
        aliases,
        bare_imported,
        is_bin_only,
        cfg_guarded_depth: 0,
        count: &mut count,
    };
    visitor.visit_file(syntax);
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
        UseTree::Rename(rename_node) => {
            let _ = rename_node;
            false
        }
    }
}

struct NoPanicVisitor<'a> {
    aliases: &'a BTreeSet<String>,
    bare_imported: bool,
    is_bin_only: bool,
    cfg_guarded_depth: usize,
    count: &'a mut usize,
}

impl<'ast> Visit<'ast> for NoPanicVisitor<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if has_cfg_test_attr(item_attrs(item)) {
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let guarded = has_any_cfg_attr(&node.attrs);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        visit::visit_item_mod(self, node);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_sub(1);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let guarded = has_any_cfg_attr(&node.attrs);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        visit::visit_item_impl(self, node);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_sub(1);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if self.cfg_guarded_depth == 0
            && !has_any_cfg_attr(&node.attrs)
            && is_eligible_no_panic_fn(
                &node.vis,
                &node.sig.ident.to_string(),
                &node.block,
                self.is_bin_only,
            )
            && has_verified_no_panic_attr(&node.attrs, self.aliases, self.bare_imported)
        {
            *self.count = self.count.saturating_add(1);
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if self.cfg_guarded_depth == 0
            && !has_any_cfg_attr(&node.attrs)
            && is_eligible_no_panic_fn(
                &node.vis,
                &node.sig.ident.to_string(),
                &node.block,
                self.is_bin_only,
            )
            && has_verified_no_panic_attr(&node.attrs, self.aliases, self.bare_imported)
        {
            *self.count = self.count.saturating_add(1);
        }
        visit::visit_impl_item_fn(self, node);
    }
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
