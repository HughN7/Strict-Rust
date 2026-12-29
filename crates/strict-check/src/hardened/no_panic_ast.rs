use std::collections::BTreeSet;

use syn::visit::{self, Visit};
use syn::{Attribute, UseTree, Visibility};

use crate::output::Finding;

use super::{has_cfg_test_attr, item_attrs, path_segments_string};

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
    let bare_imported = items_import_no_panic(&input.syntax.items, input.aliases);
    let cfg_macros = super::bolero_checks::collect_cfg_macro_names(input.syntax);
    let mut count: usize = 0;
    let mut visitor = NoPanicVisitor {
        rel_file: input.rel_file,
        aliases: input.aliases,
        cfg_macros: &cfg_macros,
        bare_imported,
        is_bin_only: input.is_bin_only,
        private_mod_depth: 0,
        cfg_guarded_depth: 0,
        generic_impl_depth: 0,
        fn_body_depth: 0,
        count: &mut count,
        findings,
    };
    visitor.visit_file(input.syntax);
    count
}

struct NoPanicUseScan<'a> {
    aliases: &'a BTreeSet<String>,
    stack: Vec<(UseTree, Vec<String>, bool)>,
    explicit_import: bool,
    alias_glob: bool,
    other_glob: bool,
}

impl NoPanicUseScan<'_> {
    fn step(&mut self, tree: UseTree, mut prefix: Vec<String>, unconditional: bool) {
        let is_alias =
            prefix.len() == 1 && prefix.first().is_some_and(|seg| self.aliases.contains(seg));
        match tree {
            UseTree::Path(path_node) => {
                prefix.push(ident_unraw(&path_node.ident));
                self.stack.push((*path_node.tree, prefix, unconditional));
            }
            UseTree::Group(group) => {
                for item in group.items {
                    self.stack.push((item, prefix.clone(), unconditional));
                }
            }
            UseTree::Name(name_node) => {
                self.explicit_import |=
                    unconditional && is_alias && ident_unraw(&name_node.ident) == "no_panic";
            }
            UseTree::Glob(_) if is_alias => self.alias_glob |= unconditional,
            UseTree::Glob(_) => self.other_glob = true,
            UseTree::Rename(_) => {}
        }
    }
}

fn items_import_no_panic(items: &[syn::Item], aliases: &BTreeSet<String>) -> bool {
    let stack: Vec<(UseTree, Vec<String>, bool)> = items
        .iter()
        .filter_map(|item| {
            let syn::Item::Use(use_item) = item else {
                return None;
            };
            Some((
                use_item.tree.clone(),
                Vec::new(),
                !has_any_cfg_attr(&use_item.attrs),
            ))
        })
        .collect();
    let mut scan = NoPanicUseScan {
        aliases,
        stack,
        explicit_import: false,
        alias_glob: false,
        other_glob: false,
    };
    while let Some((tree, prefix, unconditional)) = scan.stack.pop() {
        scan.step(tree, prefix, unconditional);
    }
    scan.explicit_import || (scan.alias_glob && !scan.other_glob)
}

struct NoPanicVisitor<'a> {
    rel_file: &'a str,
    aliases: &'a BTreeSet<String>,
    cfg_macros: &'a BTreeSet<String>,
    bare_imported: bool,
    is_bin_only: bool,
    private_mod_depth: usize,
    cfg_guarded_depth: usize,
    generic_impl_depth: usize,
    fn_body_depth: usize,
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
            let alias_str = ident_unraw(alias);
            let orig_str = ident_unraw(&node.ident);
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
        let mod_name = ident_unraw(&node.ident);
        if mod_name == "no_panic" || self.aliases.contains(&mod_name) {
            self.findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!("local `mod {mod_name}` shadows the `no-panic` crate and is forbidden"),
                    "remove the shadowing `mod` definition",
                )
                .with_file(self.rel_file.to_owned()),
            );
        }
        let prev_bare = self.bare_imported;
        let is_priv = !matches!(node.vis, Visibility::Public(_)) && !self.is_bin_only;
        if is_priv {
            self.private_mod_depth = self.private_mod_depth.saturating_add(1);
        }
        if let Some((_, items)) = &node.content {
            self.bare_imported = items_import_no_panic(items, self.aliases);
        }
        visit::visit_item_mod(self, node);
        if is_priv {
            self.private_mod_depth = self.private_mod_depth.saturating_sub(1);
        }
        self.bare_imported = prev_bare;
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

    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.fn_body_depth = self.fn_body_depth.saturating_add(1);
        visit::visit_block(self, node);
        self.fn_body_depth = self.fn_body_depth.saturating_sub(1);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.check_candidate_fn(&node.attrs, &node.vis, &node.sig, &node.block);
        let is_generic = sig_is_generic(&node.sig);
        if is_generic {
            self.generic_impl_depth = self.generic_impl_depth.saturating_add(1);
        }
        self.fn_body_depth = self.fn_body_depth.saturating_add(1);
        visit::visit_item_fn(self, node);
        self.fn_body_depth = self.fn_body_depth.saturating_sub(1);
        if is_generic {
            self.generic_impl_depth = self.generic_impl_depth.saturating_sub(1);
        }
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        self.fn_body_depth = self.fn_body_depth.saturating_add(1);
        visit::visit_item_const(self, node);
        self.fn_body_depth = self.fn_body_depth.saturating_sub(1);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        self.fn_body_depth = self.fn_body_depth.saturating_add(1);
        visit::visit_item_static(self, node);
        self.fn_body_depth = self.fn_body_depth.saturating_sub(1);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let guarded = has_any_cfg_attr(&node.attrs);
        let is_generic = sig_is_generic(&node.sig);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        self.check_candidate_fn(&node.attrs, &node.vis, &node.sig, &node.block);
        if is_generic {
            self.generic_impl_depth = self.generic_impl_depth.saturating_add(1);
        }
        self.fn_body_depth = self.fn_body_depth.saturating_add(1);
        visit::visit_impl_item_fn(self, node);
        self.fn_body_depth = self.fn_body_depth.saturating_sub(1);
        if is_generic {
            self.generic_impl_depth = self.generic_impl_depth.saturating_sub(1);
        }
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_sub(1);
        }
    }

    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        let guarded = has_any_cfg_attr(super::profiles::expr_attrs(node));
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        visit::visit_expr(self, node);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_sub(1);
        }
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        let guarded = has_any_cfg_attr(&node.attrs);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        visit::visit_arm(self, node);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_sub(1);
        }
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        let guarded = has_any_cfg_attr(&node.attrs);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        self.fn_body_depth = self.fn_body_depth.saturating_add(1);
        visit::visit_impl_item_const(self, node);
        self.fn_body_depth = self.fn_body_depth.saturating_sub(1);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_sub(1);
        }
    }

    fn visit_trait_item_const(&mut self, node: &'ast syn::TraitItemConst) {
        let guarded = has_any_cfg_attr(&node.attrs);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        self.fn_body_depth = self.fn_body_depth.saturating_add(1);
        visit::visit_trait_item_const(self, node);
        self.fn_body_depth = self.fn_body_depth.saturating_sub(1);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_sub(1);
        }
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        let guarded = has_any_cfg_attr(&node.attrs);
        if guarded {
            self.cfg_guarded_depth = self.cfg_guarded_depth.saturating_add(1);
        }
        visit::visit_local(self, node);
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
            || self.fn_body_depth > 0
            || has_any_cfg_attr(attrs)
            || !has_verified_no_panic_attr(attrs, self.aliases, self.bare_imported)
        {
            return;
        }
        if sig_is_generic(sig) {
            return;
        }
        if block_has_cfg_or_cfg_macro(block, self.cfg_macros) {
            self.findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!("`#[no_panic]` function `{}` contains `#[cfg]`/`#[cfg_attr]`/`cfg!(...)`/`debug_assert!`, which can hide release-only panics", sig.ident),
                    "remove conditional compilation and debug_assert macros inside `#[no_panic]` function bodies",
                )
                .with_file(self.rel_file.to_owned()),
            );
            return;
        }
        let fn_name = ident_unraw(&sig.ident);
        if self.private_mod_depth == 0
            && is_eligible_no_panic_fn(vis, &fn_name, block, self.is_bin_only)
        {
            *self.count = self.count.saturating_add(1);
        }
    }
}

fn sig_is_generic(sig: &syn::Signature) -> bool {
    if !sig.generics.params.is_empty() {
        return true;
    }
    struct ImplTraitFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for ImplTraitFinder {
        fn visit_type_impl_trait(&mut self, _node: &'ast syn::TypeImplTrait) {
            self.found = true;
        }
    }

    let mut finder = ImplTraitFinder { found: false };
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pat_type) = arg {
            finder.visit_type(&pat_type.ty);
        }
    }
    finder.found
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
            prefix.push(ident_unraw(&node.ident));
            stack.push((&node.tree, prefix));
            false
        }
        UseTree::Group(group) => {
            stack.extend(group.items.iter().map(|item| (item, prefix.clone())));
            false
        }
        UseTree::Rename(node) => {
            let rename = ident_unraw(&node.rename);
            let orig = ident_unraw(&node.ident);
            (rename == "no_panic" && !(is_real_alias && orig == "no_panic"))
                || (aliases.contains(&rename) && !is_real_alias)
        }
        UseTree::Name(node) => {
            let name = ident_unraw(&node.ident);
            !is_real_alias && (name == "no_panic" || (!prefix.is_empty() && aliases.contains(&name)))
        }
        UseTree::Glob(_) => false,
    }
}

fn block_has_cfg_or_cfg_macro(block: &syn::Block, cfg_macros: &BTreeSet<String>) -> bool {
    struct CfgFinder<'a> {
        cfg_macros: &'a BTreeSet<String>,
        found: bool,
    }

    impl<'ast> Visit<'ast> for CfgFinder<'_> {
        fn visit_attribute(&mut self, node: &'ast Attribute) {
            let path = path_segments_string(node.path());
            if path == "cfg"
                || path == "cfg_attr"
                || path.ends_with("::cfg")
                || path.ends_with("::cfg_attr")
            {
                self.found = true;
            }
            visit::visit_attribute(self, node);
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            let last = node
                .path
                .segments
                .last()
                .map(|seg| ident_unraw(&seg.ident));
            if last.as_deref().is_some_and(|name| {
                matches!(name, "cfg" | "debug_assert" | "debug_assert_eq" | "debug_assert_ne")
                    || self.cfg_macros.contains(name)
            }) || super::bolero_checks::token_stream_has_any_ident(
                &node.tokens,
                &["cfg", "cfg_attr", "debug_assert", "debug_assert_eq", "debug_assert_ne"],
            ) {
                self.found = true;
            }
            visit::visit_macro(self, node);
        }
    }

    let mut finder = CfgFinder {
        cfg_macros,
        found: false,
    };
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
        path == "cfg"
            || path == "cfg_attr"
            || path.ends_with("::cfg")
            || path.ends_with("::cfg_attr")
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

fn ident_unraw(ident: &syn::Ident) -> String {
    let raw = ident.to_string();
    raw.strip_prefix("r#").unwrap_or(&raw).to_owned()
}
