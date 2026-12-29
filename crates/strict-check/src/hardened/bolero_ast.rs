use std::collections::BTreeSet;

use proc_macro2::Span;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, UseTree};

use crate::output::Finding;
use crate::scanner::span_pos;

use super::{
    is_const_false_cond, is_zero_duration_expr, is_zero_int_expr, path_segments_string,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum BoleroTargetKind {
    Lib,
    Test(String),
    Bin(String),
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct DiscoveredHarness {
    pub pkg_name: String,
    pub mod_qualified: String,
    pub fn_name: String,
    pub target: BoleroTargetKind,
}

#[derive(Debug, Clone)]
pub(super) struct OutsideTestLocation {
    pub rel_file: String,
    pub line: Option<u32>,
    pub col: Option<u32>,
}

#[derive(Default)]
pub(super) struct BoleroDiscovery {
    pub harnesses: BTreeSet<DiscoveredHarness>,
    pub outside_test: Vec<OutsideTestLocation>,
}

pub(super) struct BoleroAstInput<'a> {
    pub pkg_name: &'a str,
    pub rel_file: &'a str,
    pub has_bolero_dep: bool,
    pub file_mod: Option<String>,
    pub initial_blocked: bool,
    pub target: &'a BoleroTargetKind,
    pub syntax: &'a syn::File,
}

pub(super) fn inspect_bolero_ast(
    input: BoleroAstInput<'_>,
    discovery: &mut BoleroDiscovery,
    findings: &mut Vec<Finding>,
) {
    let imported_macros = collect_bolero_imported_macros(input.syntax);
    let mut visitor = BoleroAstVisitor {
        pkg_name: input.pkg_name,
        rel_file: input.rel_file,
        has_bolero_dep: input.has_bolero_dep,
        imported_macros: &imported_macros,
        mod_stack: input.file_mod.into_iter().collect(),
        current_test_fn: None,
        current_fn_blocked: false,
        current_fn_has_runner: false,
        current_fn_has_harness: false,
        mod_blocked_depth: usize::from(input.initial_blocked),
        target: input.target,
        discovery,
        findings,
    };
    visitor.visit_file(input.syntax);
}

fn collect_bolero_imported_macros(syntax: &syn::File) -> BTreeSet<String> {
    struct UseCollector {
        trees: Vec<UseTree>,
    }

    impl<'ast> Visit<'ast> for UseCollector {
        fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
            if !has_cfg_attr(&node.attrs) {
                self.trees.push(node.tree.clone());
            }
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
    has_bolero_dep: bool,
    imported_macros: &'a BTreeSet<String>,
    mod_stack: Vec<String>,
    current_test_fn: Option<String>,
    current_fn_blocked: bool,
    current_fn_has_runner: bool,
    current_fn_has_harness: bool,
    mod_blocked_depth: usize,
    target: &'a BoleroTargetKind,
    discovery: &'a mut BoleroDiscovery,
    findings: &'a mut Vec<Finding>,
}

impl<'ast> Visit<'ast> for BoleroAstVisitor<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        let blocked = has_ignore_or_cfg(super::item_attrs(item));
        if blocked {
            self.mod_blocked_depth = self.mod_blocked_depth.saturating_add(1);
        }
        visit::visit_item(self, item);
        if blocked {
            self.mod_blocked_depth = self.mod_blocked_depth.saturating_sub(1);
        }
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if let Some((_, alias)) = &node.rename
            && alias == "bolero"
            && node.ident != "bolero"
        {
            self.findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    "aliasing a crate via `extern crate ... as bolero` shadows `bolero` and is forbidden",
                    "remove the shadowing `extern crate ... as bolero` declaration",
                )
                .with_file(self.rel_file.to_owned()),
            );
        }
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if node.ident == "bolero" {
            self.findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    "local `mod bolero` shadows the `bolero` crate and is forbidden",
                    "remove the shadowing `mod bolero` definition and depend on `bolero`",
                )
                .with_file(self.rel_file.to_owned()),
            );
        }
        self.mod_stack.push(node.ident.to_string());
        visit::visit_item_mod(self, node);
        let _ = self.mod_stack.pop();
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if use_tree_aliases_bolero(&node.tree) {
            self.findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    "aliasing `bolero` via `use ... as bolero` shadows the `bolero` crate and is forbidden",
                    "remove the shadowing `as bolero` import",
                )
                .with_file(self.rel_file.to_owned()),
            );
        }
        visit::visit_item_use(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if self.has_bolero_dep
            && let Some(ident) = node.ident.as_ref()
            && (ident == "check"
                || ident == "test"
                || self.imported_macros.contains(&ident.to_string()))
        {
            self.findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    "local `macro_rules!` shadows Bolero harness macros",
                    "rename the local macro so it does not shadow `bolero::check!` / `bolero::test!` or its aliases",
                )
                .with_file(self.rel_file.to_owned()),
            );
        }
        visit::visit_item_macro(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let prev_fn = self.current_test_fn.take();
        let prev_blocked = self.current_fn_blocked;
        let prev_runner = self.current_fn_has_runner;
        let prev_harness = self.current_fn_has_harness;

        self.current_fn_blocked =
            prev_blocked || self.mod_blocked_depth > 0 || has_ignore_or_cfg(&node.attrs);
        self.current_fn_has_runner = block_has_bolero_runner(&node.block, self.imported_macros);
        self.current_fn_has_harness = false;
        if has_test_attr(&node.attrs) {
            self.current_test_fn = Some(node.sig.ident.to_string());
        }
        visit::visit_item_fn(self, node);
        validate_finished_harness_fn(self, &node.block);

        self.current_test_fn = prev_fn;
        self.current_fn_blocked = prev_blocked;
        self.current_fn_has_runner = prev_runner;
        self.current_fn_has_harness = prev_harness;
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if !is_bolero_macro(&node.path, self.imported_macros) {
            visit::visit_macro(self, node);
            return;
        }
        self.current_fn_has_harness = true;
        if !self.has_bolero_dep {
            self.findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    format!("crate `{}` invokes Bolero macro without declaring `bolero` in Cargo.toml", self.pkg_name),
                    "add `bolero` to `[dev-dependencies]` (or `[dependencies]`)",
                )
                .with_file(self.rel_file.to_owned()),
            );
        }
        if self.current_fn_blocked {
            self.findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    "Bolero harness or enclosing module uses `#[ignore]` or `#[cfg(...)]`",
                    "remove `#[ignore]` and `#[cfg(...)]` from Bolero harnesses and enclosing modules",
                )
                .with_file(self.rel_file.to_owned()),
            );
            visit::visit_macro(self, node);
            return;
        }
        record_bolero_macro_site(self, node);
        visit::visit_macro(self, node);
    }
}

fn validate_finished_harness_fn(visitor: &mut BoleroAstVisitor<'_>, block: &syn::Block) {
    if !visitor.current_fn_has_harness {
        return;
    }
    if block_has_inner_cfg(block) {
        visitor.findings.push(
            Finding::error(
                "SR-H-BOLERO",
                "Bolero harness body contains `#[cfg]` or `#[cfg_attr]` attribute",
                "remove conditional compilation inside Bolero harness functions",
            )
            .with_file(visitor.rel_file.to_owned()),
        );
    }
    if block_has_zero_iters_or_if_false(block) {
        visitor.findings.push(
            Finding::error(
                "SR-H-BOLERO",
                "Bolero harness disables execution via zero iterations, zero time, early `return`, or constant-false branch",
                "remove zero-iteration, zero-time, early return, and dead-branch guards around Bolero harnesses",
            )
            .with_file(visitor.rel_file.to_owned()),
        );
    }
    if !visitor.current_fn_has_runner {
        visitor.findings.push(
            Finding::error(
                "SR-H-BOLERO",
                "Bolero harness must chain `.for_each(...)` or `.run(...)` onto `bolero::check!` / `bolero::test!`",
                "chain `.for_each(...)` or `.run(...)` directly onto `bolero::check!()` / `bolero::test!()`",
            )
            .with_file(visitor.rel_file.to_owned()),
        );
    }
}

fn use_tree_aliases_bolero(root: &UseTree) -> bool {
    let mut stack: Vec<(&UseTree, Vec<String>)> = vec![(root, Vec::new())];
    while let Some((tree, prefix)) = stack.pop() {
        if step_alias_bolero_tree(tree, prefix, &mut stack) {
            return true;
        }
    }
    false
}

fn step_alias_bolero_tree<'a>(
    tree: &'a UseTree,
    mut prefix: Vec<String>,
    stack: &mut Vec<(&'a UseTree, Vec<String>)>,
) -> bool {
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
            node.rename == "bolero" && !(prefix.is_empty() && node.ident == "bolero")
        }
        UseTree::Name(node) => node.ident == "bolero" && !prefix.is_empty(),
        UseTree::Glob(_) => false,
    }
}

fn block_has_inner_cfg(block: &syn::Block) -> bool {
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
    }

    let mut finder = CfgFinder { found: false };
    finder.visit_block(block);
    finder.found
}

fn record_bolero_macro_site(visitor: &mut BoleroAstVisitor<'_>, node: &syn::Macro) {
    if let Some(fn_name) = &visitor.current_test_fn {
        let mod_qualified = if visitor.mod_stack.is_empty() {
            fn_name.clone()
        } else {
            format!("{}::{fn_name}", visitor.mod_stack.join("::"))
        };
        visitor.discovery.harnesses.insert(DiscoveredHarness {
            pkg_name: visitor.pkg_name.to_owned(),
            mod_qualified,
            fn_name: fn_name.clone(),
            target: visitor.target.clone(),
        });
        return;
    }
    let span = node
        .path
        .segments
        .first()
        .map_or_else(Span::call_site, |seg| seg.ident.span());
    let (line, col) = span_pos(span);
    visitor.discovery.outside_test.push(OutsideTestLocation {
        rel_file: visitor.rel_file.to_owned(),
        line,
        col,
    });
}

fn block_has_bolero_runner(block: &syn::Block, imported_macros: &BTreeSet<String>) -> bool {
    struct RunnerFinder<'a> {
        imported: &'a BTreeSet<String>,
        found: bool,
    }

    impl<'ast> Visit<'ast> for RunnerFinder<'_> {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if matches!(node.method.to_string().as_str(), "for_each" | "run")
                && receiver_chains_from_bolero(&node.receiver, self.imported)
            {
                self.found = true;
            }
            visit::visit_expr_method_call(self, node);
        }
    }

    let mut finder = RunnerFinder {
        imported: imported_macros,
        found: false,
    };
    finder.visit_block(block);
    finder.found
}

fn receiver_chains_from_bolero(mut expr: &Expr, imported_macros: &BTreeSet<String>) -> bool {
    loop {
        if let Expr::MethodCall(call) = expr {
            expr = &call.receiver;
        } else if let Expr::Paren(paren) = expr {
            expr = &paren.expr;
        } else if let Expr::Group(group) = expr {
            expr = &group.expr;
        } else if let Expr::Macro(mac) = expr {
            return is_bolero_macro(&mac.mac.path, imported_macros);
        } else {
            return false;
        }
    }
}

fn block_has_zero_iters_or_if_false(block: &syn::Block) -> bool {
    struct SabotageFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for SabotageFinder {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if node.method == "with_iterations"
                && node.args.first().is_some_and(is_zero_int_expr)
            {
                self.found = true;
            }
            if node.method == "with_test_time"
                && node.args.first().is_some_and(is_zero_duration_expr)
            {
                self.found = true;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_return(&mut self, _node: &'ast syn::ExprReturn) {
            self.found = true;
        }

        fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
            if is_const_false_cond(&node.cond) {
                self.found = true;
            }
            visit::visit_expr_if(self, node);
        }
    }

    let mut finder = SabotageFinder { found: false };
    finder.visit_block(block);
    finder.found
}

fn has_ignore_or_cfg(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let path = path_segments_string(attr.path());
        path == "ignore" || path == "cfg" || path == "cfg_attr"
    })
}

fn has_cfg_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let path = path_segments_string(attr.path());
        path == "cfg" || path == "cfg_attr"
    })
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
