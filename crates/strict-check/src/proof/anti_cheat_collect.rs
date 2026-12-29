use syn::visit::{self, Visit};

use crate::output::Finding;

use super::anti_cheat_helpers::{HelperFnInput, HelperTable};
use super::anti_cheat_macros::has_kani_context_attr;
use super::shared::{ident_unraw, syn_path_normalized};

pub(super) struct HelperRegCtx<'a> {
    pub parent_in_kani: bool,
    pub rel_file: &'a str,
    pub helpers: &'a mut HelperTable,
    pub findings: &'a mut Vec<Finding>,
}

pub(super) fn collect_file_helpers(
    rel_file: &str,
    syntax: &syn::File,
    helpers: &mut HelperTable,
    findings: &mut Vec<Finding>,
) {
    struct FileHelperCollector<'a> {
        kani_depth: usize,
        rel_file: &'a str,
        helpers: &'a mut HelperTable,
        findings: &'a mut Vec<Finding>,
    }

    impl<'a> Visit<'a> for FileHelperCollector<'_> {
        fn visit_item_use(&mut self, item_use: &'a syn::ItemUse) {
            self.helpers.record_use_tree(&item_use.tree);
            visit::visit_item_use(self, item_use);
        }
        fn visit_item_mod(&mut self, item_mod: &'a syn::ItemMod) {
            let pushed = has_kani_context_attr(&item_mod.attrs);
            if pushed {
                self.kani_depth = self.kani_depth.saturating_add(1);
            }
            visit::visit_item_mod(self, item_mod);
            if pushed {
                self.kani_depth = self.kani_depth.saturating_sub(1);
            }
        }
        fn visit_item_fn(&mut self, item_fn: &'a syn::ItemFn) {
            let mut reg = HelperRegCtx {
                parent_in_kani: self.kani_depth > 0,
                rel_file: self.rel_file,
                helpers: self.helpers,
                findings: self.findings,
            };
            register_free_fn_or_root(item_fn, &mut reg);
        }
        fn visit_item_trait(&mut self, item_trait: &'a syn::ItemTrait) {
            let mut reg = HelperRegCtx {
                parent_in_kani: self.kani_depth > 0,
                rel_file: self.rel_file,
                helpers: self.helpers,
                findings: self.findings,
            };
            register_trait_helpers(item_trait, &mut reg);
        }
    }

    let mut collector = FileHelperCollector {
        kani_depth: 0,
        rel_file,
        helpers,
        findings,
    };
    collector.visit_file(syntax);
}

fn register_free_fn_or_root(item_fn: &syn::ItemFn, reg: &mut HelperRegCtx<'_>) {
    let fn_name = ident_unraw(&item_fn.sig.ident);
    let is_proof = item_fn
        .attrs
        .iter()
        .any(|attr| syn_path_normalized(attr.path()) == "kani::proof");
    if is_proof {
        reg.helpers.record_proof_root(fn_name);
        return;
    }
    if !reg.parent_in_kani && !has_kani_context_attr(&item_fn.attrs) {
        return;
    }
    reg.helpers.register_fn(
        HelperFnInput {
            name: fn_name,
            vis: &item_fn.vis,
            inputs: &item_fn.sig.inputs,
            block: &item_fn.block,
            is_trait_method: false,
            rel_file: reg.rel_file,
            span: item_fn.sig.ident.span(),
        },
        reg.findings,
    );
}

pub(super) fn register_trait_helpers(item_trait: &syn::ItemTrait, reg: &mut HelperRegCtx<'_>) {
    let trait_in_kani = reg.parent_in_kani || has_kani_context_attr(&item_trait.attrs);
    for trait_item in &item_trait.items {
        let syn::TraitItem::Fn(method) = trait_item else {
            continue;
        };
        let Some(default_block) = &method.default else {
            continue;
        };
        if !trait_in_kani && !has_kani_context_attr(&method.attrs) {
            continue;
        }
        reg.helpers.register_fn(
            HelperFnInput {
                name: ident_unraw(&method.sig.ident),
                vis: &item_trait.vis,
                inputs: &method.sig.inputs,
                block: default_block,
                is_trait_method: true,
                rel_file: reg.rel_file,
                span: method.sig.ident.span(),
            },
            reg.findings,
        );
    }
}

pub(super) fn use_tree_shadows_kani(root: &syn::UseTree) -> bool {
    let mut stack = vec![(root, Vec::<String>::new())];
    while let Some((tree, prefix)) = stack.pop() {
        if step_kani_shadow_tree(tree, prefix, &mut stack) {
            return true;
        }
    }
    false
}

fn step_kani_shadow_tree<'a>(
    tree: &'a syn::UseTree,
    mut prefix: Vec<String>,
    stack: &mut Vec<(&'a syn::UseTree, Vec<String>)>,
) -> bool {
    match tree {
        syn::UseTree::Path(node) => {
            prefix.push(ident_unraw(&node.ident));
            stack.push((&node.tree, prefix));
            false
        }
        syn::UseTree::Group(group) => {
            stack.extend(group.items.iter().map(|item| (item, prefix.clone())));
            false
        }
        syn::UseTree::Rename(node) => {
            ident_unraw(&node.rename) == "kani"
                && !(prefix.is_empty() && ident_unraw(&node.ident) == "kani")
        }
        syn::UseTree::Name(node) => ident_unraw(&node.ident) == "kani" && !prefix.is_empty(),
        syn::UseTree::Glob(_) => false,
    }
}

pub(super) fn remove_shadowed_use_names(
    root_tree: &syn::UseTree,
    aliases: &mut std::collections::BTreeSet<String>,
) {
    let mut stack = vec![root_tree];
    while let Some(tree) = stack.pop() {
        match tree {
            syn::UseTree::Path(path_node) => stack.push(&path_node.tree),
            syn::UseTree::Group(group) => stack.extend(group.items.iter()),
            syn::UseTree::Name(name_node) => {
                aliases.remove(&ident_unraw(&name_node.ident));
            }
            syn::UseTree::Rename(rename_node) if ident_unraw(&rename_node.rename) != "_" => {
                aliases.remove(&ident_unraw(&rename_node.rename));
            }
            syn::UseTree::Rename(_) | syn::UseTree::Glob(_) => {}
        }
    }
}

pub(super) fn collect_kani_any_aliases_from_use(
    root_tree: &syn::UseTree,
    aliases: &mut std::collections::BTreeSet<String>,
) {
    let mut stack: Vec<(&syn::UseTree, Vec<String>)> = vec![(root_tree, Vec::new())];
    while let Some((tree, prefix)) = stack.pop() {
        step_kani_any_use_tree(tree, prefix, &mut stack, aliases);
    }
}

fn step_kani_any_use_tree<'a>(
    tree: &'a syn::UseTree,
    mut prefix: Vec<String>,
    stack: &mut Vec<(&'a syn::UseTree, Vec<String>)>,
    aliases: &mut std::collections::BTreeSet<String>,
) {
    match tree {
        syn::UseTree::Path(path_node) => {
            prefix.push(ident_unraw(&path_node.ident));
            stack.push((&path_node.tree, prefix));
        }
        syn::UseTree::Group(group) => {
            stack.extend(group.items.iter().map(|item| (item, prefix.clone())));
        }
        syn::UseTree::Name(name_node) => {
            if is_kani_any_use_leaf(&prefix, &ident_unraw(&name_node.ident)) {
                aliases.insert(String::from("any"));
            }
        }
        syn::UseTree::Rename(rename_node) => {
            let alias = ident_unraw(&rename_node.rename);
            if is_kani_any_use_leaf(&prefix, &ident_unraw(&rename_node.ident)) && alias != "_" {
                aliases.insert(alias);
            }
        }
        syn::UseTree::Glob(_) => {}
    }
}

fn is_kani_any_use_leaf(prefix: &[String], ident: &str) -> bool {
    (prefix == ["kani"] && ident == "any") || (prefix == ["kani", "any"] && ident == "self")
}

pub(super) fn is_forbidden_macro_cheat_token(name: &str) -> bool {
    matches!(
        name,
        "admit"
            | "assume"
            | "external_body"
            | "external_fn_specification"
            | "external_type_specification"
            | "external_trait_specification"
            | "external_trait_extension"
            | "exec_allows_no_decreases_clause"
            | "allow_in_spec"
            | "assume_specification"
            | "axiom"
            | "stub"
            | "stub_verified"
            | "unwind"
            | "should_panic"
            | "external"
    )
}

pub(super) fn has_metavar_cfg_attr(attr_stream: &proc_macro2::TokenStream) -> bool {
    let trees: Vec<proc_macro2::TokenTree> = attr_stream.clone().into_iter().collect();
    matches!(
        trees.as_slice(),
        [proc_macro2::TokenTree::Ident(kw), proc_macro2::TokenTree::Group(group)]
            if matches!(ident_unraw(kw).as_str(), "cfg" | "cfg_attr")
                && group.stream().into_iter().any(|tok| matches!(tok, proc_macro2::TokenTree::Punct(p) if p.as_char() == '$'))
    )
}
