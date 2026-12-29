use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, FnArg, Token};
use walkdir::WalkDir;

use crate::config::discover_workspace_members;
use crate::output::Finding;

use super::anti_cheat_assume::{
    ScopeState, check_standalone_call_cheat, collect_kani_any_aliases_from_use,
    remove_shadowed_use_names, seed_fn_scope,
};
use super::anti_cheat_collect::{collect_file_helpers, use_tree_shadows_kani};
pub(super) use super::anti_cheat_collect::{HelperRegCtx, register_trait_helpers};
use super::anti_cheat_helpers::{
    HelperTable, check_forbidden_use_admit_assume, is_admit_or_assume_path,
};
use super::anti_cheat_macros::{
    MacroScanCtx, check_meta_for_cheat, collect_all_includes, has_kani_context_attr,
    scan_body_attrs, scan_macro_stream, scan_sig_attrs,
};
use super::anti_cheat_scope::FnBodyChecker;
use super::shared::{
    display_rel_path, emit_cheat, ident_unraw, insert_canon, resolve_included_file,
    syn_path_normalized,
};

struct AntiCheatScanState<'a> {
    root: &'a Path,
    visited: BTreeSet<PathBuf>,
    queue: VecDeque<PathBuf>,
    findings: &'a mut Vec<Finding>,
}

struct AntiCheatCtx<'a> {
    rel_file: &'a str,
    findings: &'a mut Vec<Finding>,
    kani_depth: usize,
    kani_any_aliases: BTreeSet<String>,
    helpers: &'a mut HelperTable,
}

#[must_use]
pub fn scan_anti_cheat(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let members = match discover_workspace_members(root) {
        Ok(list) if !list.is_empty() => list,
        Ok(_) => vec![root.to_path_buf()],
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-C-PROOF-CHEAT",
                    format!("could not enumerate workspace members for anti-cheat scan: {err}"),
                    "fix root Cargo.toml so all workspace sources can be scanned",
                )
                .with_file("Cargo.toml"),
            );
            vec![root.to_path_buf()]
        }
    };

    let mut state = AntiCheatScanState {
        root,
        visited: BTreeSet::new(),
        queue: VecDeque::new(),
        findings: &mut findings,
    };
    for member in &members {
        enqueue_member_rs_files(member, &mut state);
    }

    let mut parsed_files: Vec<(String, syn::File)> = Vec::new();
    while let Some(path) = state.queue.pop_front() {
        if let Some(parsed) = parse_rs_file(&mut state, &path) {
            parsed_files.push(parsed);
        }
    }

    let mut helpers = HelperTable::new();
    for (rel_file, syntax) in &parsed_files {
        collect_file_helpers(rel_file, syntax, &mut helpers, &mut findings);
    }
    helpers.propagate_transitive_helpers();

    for (rel_file, syntax) in &parsed_files {
        let mut ctx = AntiCheatCtx {
            rel_file,
            findings: &mut findings,
            kani_depth: 0,
            kani_any_aliases: BTreeSet::new(),
            helpers: &mut helpers,
        };
        collect_item_use_aliases(&syntax.items, &mut ctx.kani_any_aliases);
        visit::visit_file(&mut ctx, syntax);
    }
    helpers.finalize("<workspace>", &mut findings);

    findings
}

fn enqueue_member_rs_files(member: &Path, state: &mut AntiCheatScanState<'_>) {
    let walker = WalkDir::new(member)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !crate::config::is_pruned_build_dir(state.root, entry.path()))
        .flatten();

    for entry in walker {
        let path = entry.path();
        if !entry.file_type().is_symlink()
            && entry.file_type().is_file()
            && path.extension().and_then(|ext| ext.to_str()) == Some("rs")
            && insert_canon(&mut state.visited, path)
        {
            state.queue.push_back(path.to_path_buf());
        }
    }
}

fn parse_rs_file(state: &mut AntiCheatScanState<'_>, path: &Path) -> Option<(String, syn::File)> {
    let rel_file = display_rel_path(state.root, path);
    let Ok(source) = fs::read_to_string(path) else {
        state.findings.push(
            Finding::error(
                "SR-C-PROOF-CHEAT",
                format!("could not read Rust source file `{rel_file}`"),
                "ensure the source file is readable UTF-8",
            )
            .with_file(rel_file),
        );
        return None;
    };
    let syntax = match syn::parse_file(&source) {
        Ok(parsed) => parsed,
        Err(err) => {
            emit_cheat(
                state.findings,
                &rel_file,
                err.span(),
                format!("failed to parse Rust source file `{rel_file}` for anti-cheat scan: {err}"),
            );
            return None;
        }
    };
    for inc in collect_all_includes(&syntax) {
        if let Some(resolved) = resolve_included_file(state.root, path, &inc)
            && insert_canon(&mut state.visited, &resolved)
        {
            state.queue.push_back(resolved);
        }
    }
    Some((rel_file, syntax))
}

impl<'ast> Visit<'ast> for AntiCheatCtx<'_> {
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        check_meta_for_cheat(self.rel_file, node.meta.clone(), self.findings);
        visit::visit_attribute(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if let Some((_, alias)) = &node.rename
            && ident_unraw(alias) == "kani"
            && ident_unraw(&node.ident) != "kani"
        {
            emit_cheat(
                self.findings,
                self.rel_file,
                alias.span(),
                "aliasing another crate as `kani` shadows the Kani verifier crate",
            );
        }
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        check_forbidden_use_admit_assume(self.rel_file, &node.tree, self.findings);
        if use_tree_shadows_kani(&node.tree) {
            emit_cheat(
                self.findings,
                self.rel_file,
                proc_macro2::Span::call_site(),
                "aliasing or shadowing `kani` via `use` is forbidden",
            );
        }
        remove_shadowed_use_names(&node.tree, &mut self.kani_any_aliases);
        collect_kani_any_aliases_from_use(&node.tree, &mut self.kani_any_aliases);
        visit::visit_item_use(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if ident_unraw(&node.ident) == "kani" {
            emit_cheat(
                self.findings,
                self.rel_file,
                node.ident.span(),
                "local `mod kani` shadows the Kani verifier crate and can forge vacuous proofs",
            );
        }
        let pushed = has_kani_context_attr(&node.attrs);
        if pushed {
            self.kani_depth = self.kani_depth.saturating_add(1);
        }
        let saved_aliases = self.kani_any_aliases.clone();
        if let Some((_, items)) = &node.content {
            collect_item_use_aliases(items, &mut self.kani_any_aliases);
        }
        visit::visit_item_mod(self, node);
        self.kani_any_aliases = saved_aliases;
        if pushed {
            self.kani_depth = self.kani_depth.saturating_sub(1);
        }
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        let pushed = has_kani_context_attr(&node.attrs);
        if pushed {
            self.kani_depth = self.kani_depth.saturating_add(1);
        }
        let saved_aliases = self.kani_any_aliases.clone();
        visit::visit_item_trait(self, node);
        self.kani_any_aliases = saved_aliases;
        if pushed {
            self.kani_depth = self.kani_depth.saturating_sub(1);
        }
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if let Some(default_block) = &node.default {
            let fn_name = ident_unraw(&node.sig.ident);
            let req = FnBodyReq {
                fn_name: &fn_name,
                attrs: &node.attrs,
                sig: &node.sig,
                inputs: &node.sig.inputs,
                block: default_block,
                is_impl_method: false,
            };
            check_fn_body_with_nested(self, &req);
            return;
        }
        for attr in &node.attrs {
            check_meta_for_cheat(self.rel_file, attr.meta.clone(), self.findings);
        }
        scan_sig_attrs(self.rel_file, &node.sig, self.findings);
        let (sig_macros, sig_exprs) =
            super::anti_cheat_macros::collect_sig_type_macros_and_exprs(&node.sig);
        let empty_scope = ScopeState::default();
        for mac in sig_macros {
            super::anti_cheat_macros::check_non_literal_include(self.rel_file, mac, self.findings);
            let mut mac_ctx = MacroScanCtx {
                rel_file: self.rel_file,
                in_kani: self.kani_depth > 0,
                scope: &empty_scope,
                is_macro_def: false,
                helpers: Some(self.helpers),
                findings: self.findings,
            };
            scan_macro_stream(&mut mac_ctx, &mac.tokens);
        }
        for expr in sig_exprs {
            self.visit_expr(expr);
        }
        visit::visit_trait_item_fn(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        let pushed = has_kani_context_attr(&node.attrs);
        if pushed {
            self.kani_depth = self.kani_depth.saturating_add(1);
        }
        let saved_aliases = self.kani_any_aliases.clone();
        visit::visit_item_impl(self, node);
        self.kani_any_aliases = saved_aliases;
        if pushed {
            self.kani_depth = self.kani_depth.saturating_sub(1);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let fn_name = ident_unraw(&node.sig.ident);
        let req = FnBodyReq {
            fn_name: &fn_name,
            attrs: &node.attrs,
            sig: &node.sig,
            inputs: &node.sig.inputs,
            block: &node.block,
            is_impl_method: false,
        };
        check_fn_body_with_nested(self, &req);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let fn_name = ident_unraw(&node.sig.ident);
        let req = FnBodyReq {
            fn_name: &fn_name,
            attrs: &node.attrs,
            sig: &node.sig,
            inputs: &node.sig.inputs,
            block: &node.block,
            is_impl_method: true,
        };
        check_fn_body_with_nested(self, &req);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        for attr in &node.attrs {
            check_meta_for_cheat(self.rel_file, attr.meta.clone(), self.findings);
        }
        super::anti_cheat_macros::check_non_literal_include(
            self.rel_file,
            &node.mac,
            self.findings,
        );
        let in_kani = self.kani_depth > 0 || has_kani_context_attr(&node.attrs);
        let scope = ScopeState::default();
        let mut mac_ctx = MacroScanCtx {
            rel_file: self.rel_file,
            in_kani,
            scope: &scope,
            is_macro_def: node.ident.is_some(),
            helpers: Some(self.helpers),
            findings: self.findings,
        };
        scan_macro_stream(&mut mac_ctx, &node.mac.tokens);
    }

    fn visit_impl_item_macro(&mut self, node: &'ast syn::ImplItemMacro) {
        self.scan_nested_macro(&node.attrs, &node.mac);
    }

    fn visit_trait_item_macro(&mut self, node: &'ast syn::TraitItemMacro) {
        self.scan_nested_macro(&node.attrs, &node.mac);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        super::anti_cheat_macros::check_non_literal_include(
            self.rel_file,
            &node.mac,
            self.findings,
        );
        let scope = ScopeState::default();
        let mut mac_ctx = MacroScanCtx {
            rel_file: self.rel_file,
            in_kani: self.kani_depth > 0,
            scope: &scope,
            is_macro_def: false,
            helpers: Some(self.helpers),
            findings: self.findings,
        };
        scan_macro_stream(&mut mac_ctx, &node.mac.tokens);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        super::anti_cheat_macros::check_non_literal_include(self.rel_file, node, self.findings);
        let scope = ScopeState::default();
        let mut mac_ctx = MacroScanCtx {
            rel_file: self.rel_file,
            in_kani: self.kani_depth > 0,
            scope: &scope,
            is_macro_def: false,
            helpers: Some(self.helpers),
            findings: self.findings,
        };
        scan_macro_stream(&mut mac_ctx, &node.tokens);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        check_standalone_call_cheat(self.rel_file, self.kani_depth > 0, node, self.findings);
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if let Some(norm) = is_admit_or_assume_path(node) {
            let span = node
                .path
                .segments
                .first()
                .map_or_else(proc_macro2::Span::call_site, |seg| seg.ident.span());
            emit_cheat(
                self.findings,
                self.rel_file,
                span,
                format!("reference to `{norm}` is forbidden"),
            );
        }
        visit::visit_expr_path(self, node);
    }
}

impl AntiCheatCtx<'_> {
    fn scan_nested_macro(&mut self, attrs: &[Attribute], mac: &syn::Macro) {
        for attr in attrs {
            check_meta_for_cheat(self.rel_file, attr.meta.clone(), self.findings);
        }
        super::anti_cheat_macros::check_non_literal_include(self.rel_file, mac, self.findings);
        let scope = ScopeState::default();
        let mut mac_ctx = MacroScanCtx {
            rel_file: self.rel_file,
            in_kani: self.kani_depth > 0,
            scope: &scope,
            is_macro_def: false,
            helpers: Some(self.helpers),
            findings: self.findings,
        };
        scan_macro_stream(&mut mac_ctx, &mac.tokens);
    }
}

fn collect_item_use_aliases(items: &[syn::Item], aliases: &mut BTreeSet<String>) {
    for item in items {
        super::anti_cheat_helpers::apply_single_item_alias(item, aliases);
    }
}

struct FnBodyReq<'a> {
    fn_name: &'a str,
    attrs: &'a [Attribute],
    sig: &'a syn::Signature,
    inputs: &'a Punctuated<FnArg, Token![,]>,
    block: &'a syn::Block,
    is_impl_method: bool,
}

fn check_fn_body_with_nested(ctx: &mut AntiCheatCtx<'_>, req: &FnBodyReq<'_>) {
    for attr in req.attrs {
        check_meta_for_cheat(ctx.rel_file, attr.meta.clone(), ctx.findings);
    }
    scan_sig_attrs(ctx.rel_file, req.sig, ctx.findings);
    scan_body_attrs(ctx.rel_file, req.block, ctx.findings);
    let in_kani = ctx.kani_depth > 0 || has_kani_context_attr(req.attrs);
    let is_proof = req
        .attrs
        .iter()
        .any(|attr| syn_path_normalized(attr.path()) == "kani::proof");
    if is_proof {
        ctx.helpers.record_proof_root(req.fn_name.to_owned());
    }
    let mut scope = seed_fn_scope(req.inputs, in_kani && !req.is_impl_method);
    let mut aliases = ctx.kani_any_aliases.clone();
    super::anti_cheat_helpers::remove_param_aliases(req.inputs, &mut aliases);
    let mut checker = FnBodyChecker {
        rel_file: ctx.rel_file,
        caller_name: req.fn_name.to_owned(),
        in_kani,
        kani_any_aliases: aliases,
        helpers: ctx.helpers,
        findings: ctx.findings,
        nested_items: Vec::new(),
    };
    let (sig_macros, sig_exprs) =
        super::anti_cheat_macros::collect_sig_type_macros_and_exprs(req.sig);
    checker.check_type_nodes(sig_macros, sig_exprs, &mut scope, 0);
    checker.check_block_depth(req.block, &mut scope, 0);
    let nested = checker.nested_items;
    let saved_aliases = ctx.kani_any_aliases.clone();
    for entry in nested {
        ctx.kani_any_aliases = entry.kani_any_aliases;
        let pushed_kani = entry.in_kani && ctx.kani_depth == 0;
        if pushed_kani {
            ctx.kani_depth = ctx.kani_depth.saturating_add(1);
        }
        ctx.visit_item(entry.item);
        if pushed_kani {
            ctx.kani_depth = ctx.kani_depth.saturating_sub(1);
        }
    }
    ctx.kani_any_aliases = saved_aliases;
}
