use std::collections::BTreeSet;

use proc_macro2::{Span, TokenStream};
use syn::visit::{self, Visit};
use syn::{Expr, Pat, UseTree};

use crate::output::Finding;

use super::anti_cheat_eval::{
    collect_expr_field_chain, collect_expr_idents, expr_contains_call, expr_has_non_kani_call,
    has_trivial_self_comparison, is_constant_or_vacuous, is_kani_any_expr, member_to_string,
    unwrap_pat_wrappers,
};
use super::shared::{emit_cheat, ident_unraw, syn_path_normalized, unwrap_expr_wrappers};

#[derive(Debug, Clone, Default)]
pub(super) struct ScopeState {
    pub symbolic_vars: BTreeSet<String>,
    pub call_bound_vars: BTreeSet<String>,
    pub local_declared: BTreeSet<String>,
}

impl ScopeState {
    pub(super) fn child_scope(&self) -> Self {
        Self {
            symbolic_vars: self.symbolic_vars.clone(),
            call_bound_vars: self.call_bound_vars.clone(),
            local_declared: BTreeSet::new(),
        }
    }

    pub(super) fn merge_child_reassignments(&mut self, child: &Self) {
        let mut to_remove = Vec::new();
        for name in &self.symbolic_vars {
            if !is_declared_in_scope(name, &child.local_declared)
                && !child.symbolic_vars.contains(name)
            {
                to_remove.push(name.clone());
            }
        }
        for name in to_remove {
            self.symbolic_vars.remove(&name);
        }
        for name in &child.call_bound_vars {
            if !is_declared_in_scope(name, &child.local_declared) {
                self.call_bound_vars.insert(name.clone());
            }
        }
    }
}

fn is_declared_in_scope(name: &str, local_declared: &BTreeSet<String>) -> bool {
    if local_declared.contains(name) {
        return true;
    }
    name.split('.')
        .next()
        .is_some_and(|root| local_declared.contains(root))
}

pub(super) fn check_standalone_call_cheat(
    rel_file: &str,
    in_kani: bool,
    call: &syn::ExprCall,
    findings: &mut Vec<Finding>,
) {
    let empty_scope = ScopeState::default();
    let mut call_ctx = CallCheckCtx {
        rel_file,
        in_kani,
        scope: &empty_scope,
        findings,
    };
    check_call_cheat(&mut call_ctx, call);
}

pub(super) fn seed_fn_scope(
    inputs: &syn::punctuated::Punctuated<syn::FnArg, syn::Token![,]>,
    in_kani: bool,
) -> ScopeState {
    let mut scope = ScopeState::default();
    if !in_kani {
        return scope;
    }
    for arg in inputs {
        let syn::FnArg::Typed(pat_type) = arg else {
            continue;
        };
        for name in collect_pat_idents(&pat_type.pat) {
            scope.symbolic_vars.insert(name);
        }
    }
    scope
}

pub(super) fn remove_shadowed_use_names(root_tree: &UseTree, aliases: &mut BTreeSet<String>) {
    let mut stack = vec![root_tree];
    while let Some(tree) = stack.pop() {
        match tree {
            UseTree::Path(path_node) => stack.push(&path_node.tree),
            UseTree::Group(group) => stack.extend(group.items.iter()),
            UseTree::Name(name_node) => {
                aliases.remove(&ident_unraw(&name_node.ident));
            }
            UseTree::Rename(rename_node) if ident_unraw(&rename_node.rename) != "_" => {
                aliases.remove(&ident_unraw(&rename_node.rename));
            }
            UseTree::Rename(_) | UseTree::Glob(_) => {}
        }
    }
}

pub(super) fn collect_kani_any_aliases_from_use(
    root_tree: &UseTree,
    aliases: &mut BTreeSet<String>,
) {
    let mut stack: Vec<(&UseTree, Vec<String>)> = vec![(root_tree, Vec::new())];
    while let Some((tree, prefix)) = stack.pop() {
        step_kani_any_use_tree(tree, prefix, &mut stack, aliases);
    }
}

fn step_kani_any_use_tree<'a>(
    tree: &'a UseTree,
    mut prefix: Vec<String>,
    stack: &mut Vec<(&'a UseTree, Vec<String>)>,
    aliases: &mut BTreeSet<String>,
) {
    match tree {
        UseTree::Path(path_node) => {
            prefix.push(ident_unraw(&path_node.ident));
            stack.push((&path_node.tree, prefix));
        }
        UseTree::Group(group) => {
            for item in &group.items {
                stack.push((item, prefix.clone()));
            }
        }
        UseTree::Name(name_node) => {
            if is_kani_any_use_leaf(&prefix, &ident_unraw(&name_node.ident)) {
                aliases.insert(String::from("any"));
            }
        }
        UseTree::Rename(rename_node) => {
            let alias = ident_unraw(&rename_node.rename);
            if is_kani_any_use_leaf(&prefix, &ident_unraw(&rename_node.ident)) && alias != "_" {
                aliases.insert(alias);
            }
        }
        UseTree::Glob(_) => {}
    }
}

fn is_kani_any_use_leaf(prefix: &[String], ident: &str) -> bool {
    (prefix == ["kani"] && ident == "any") || (prefix == ["kani", "any"] && ident == "self")
}

pub(super) struct CallCheckCtx<'a> {
    pub rel_file: &'a str,
    pub in_kani: bool,
    pub scope: &'a ScopeState,
    pub findings: &'a mut Vec<Finding>,
}

pub(super) fn check_call_cheat(ctx: &mut CallCheckCtx<'_>, call: &syn::ExprCall) {
    let mut func: &Expr = &call.func;
    while let Expr::Paren(paren) = func {
        func = &paren.expr;
    }
    let Expr::Path(ep) = func else {
        return;
    };
    if ep.qself.is_some() {
        return;
    }
    let norm = syn_path_normalized(&ep.path);
    let span = ep
        .path
        .segments
        .first()
        .map_or_else(Span::call_site, |seg| seg.ident.span());

    if norm == "admit" || norm.ends_with("::admit") {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            format!("proof-cheat call `{norm}(...)` is forbidden"),
        );
        return;
    }
    if norm == "assume" || norm.ends_with("::assume") {
        check_assume_call(ctx, call, &norm, span);
    }
}

pub(super) fn validate_kani_assume_tokens(
    tokens: &TokenStream,
    in_kani_context: bool,
    scope: &ScopeState,
    _is_macro_def: bool,
) -> Option<&'static str> {
    if !in_kani_context {
        return Some("`kani::assume(...)` called outside `#[kani::proof]` or `#[cfg(kani)]` context");
    }
    if let Ok(expr) = syn::parse2::<Expr>(tokens.clone()) {
        return validate_kani_assume_expr(&expr, in_kani_context, scope);
    }
    Some("`kani::assume(...)` inside macro does not constrain a valid symbolic expression")
}

pub(super) fn bind_local_pat(
    root_pat: &Pat,
    root_init: Option<&Expr>,
    scope: &mut ScopeState,
    kani_any_aliases: &mut BTreeSet<String>,
) {
    if pat_has_ref_mut(root_pat)
        && let Some(init_expr) = root_init
    {
        for ident in collect_expr_idents(init_expr) {
            clear_var_and_fields(&ident, scope);
        }
    }
    let mut stack = vec![(root_pat, root_init)];
    while let Some((pat, init)) = stack.pop() {
        let inner_pat = unwrap_pat_wrappers(pat);
        let inner_init = init.map(unwrap_expr_wrappers);
        if let (Pat::Tuple(pat_tuple), Some(Expr::Tuple(expr_tuple))) = (inner_pat, inner_init) {
            push_tuple_pat_pairs(pat_tuple, expr_tuple, &mut stack);
            continue;
        }
        if let Pat::Ident(pat_ident) = inner_pat {
            let name = ident_unraw(&pat_ident.ident);
            kani_any_aliases.remove(&name);
            scope.local_declared.insert(name.clone());
            apply_ident_place(&name, inner_init, scope, kani_any_aliases);
            continue;
        }
        bind_non_ident_pat(inner_pat, inner_init, scope, kani_any_aliases);
    }
}

fn pat_has_ref_mut(pat: &Pat) -> bool {
    struct RefMutFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for RefMutFinder {
        fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
            if node.by_ref.is_some() && node.mutability.is_some() {
                self.found = true;
            }
            visit::visit_pat_ident(self, node);
        }
    }

    let mut finder = RefMutFinder { found: false };
    finder.visit_pat(pat);
    finder.found
}

pub(super) fn apply_assign_target(
    root_target: &Expr,
    root_rhs: Option<&Expr>,
    scope: &mut ScopeState,
    kani_any_aliases: &BTreeSet<String>,
) {
    let mut stack = vec![(root_target, root_rhs)];
    while let Some((target, rhs)) = stack.pop() {
        let inner_target = unwrap_expr_wrappers(target);
        let inner_rhs = rhs.map(unwrap_expr_wrappers);
        if let (Expr::Tuple(lhs_tuple), Some(Expr::Tuple(rhs_tuple))) = (inner_target, inner_rhs) {
            push_tuple_expr_pairs(lhs_tuple, rhs_tuple, &mut stack);
            continue;
        }
        if let Some(name) = single_ident_path(inner_target) {
            apply_ident_place(&name, inner_rhs, scope, kani_any_aliases);
            continue;
        }
        if let Expr::Field(field_expr) = inner_target
            && let Some(place) = collect_expr_field_chain(field_expr)
        {
            apply_field_assign(&place, inner_rhs, scope, kani_any_aliases);
            continue;
        }
        invalidate_target_idents(inner_target, inner_rhs, scope, kani_any_aliases);
    }
}

fn apply_ident_place(
    name: &str,
    init: Option<&Expr>,
    scope: &mut ScopeState,
    kani_any_aliases: &BTreeSet<String>,
) {
    clear_var_and_fields(name, scope);
    if let Some(expr) = init {
        apply_place_value(name, expr, scope, kani_any_aliases);
    }
}

fn check_assume_call(
    ctx: &mut CallCheckCtx<'_>,
    call: &syn::ExprCall,
    norm: &str,
    span: Span,
) {
    if norm != "kani::assume" {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            format!("bare or non-Kani `{norm}(...)` is forbidden"),
        );
        return;
    }
    let Some(arg) = call.args.first() else {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            "`kani::assume()` without a boolean condition is forbidden",
        );
        return;
    };
    if call.args.len() != 1 {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            "`kani::assume(...)` must take exactly one condition argument",
        );
        return;
    }
    if let Some(reason) = validate_kani_assume_expr(arg, ctx.in_kani, ctx.scope) {
        emit_cheat(ctx.findings, ctx.rel_file, span, reason);
    }
}

fn validate_kani_assume_expr(
    expr: &Expr,
    in_kani_context: bool,
    scope: &ScopeState,
) -> Option<&'static str> {
    if !in_kani_context {
        return Some("`kani::assume(...)` called outside `#[kani::proof]` or `#[cfg(kani)]` context");
    }
    if is_constant_or_vacuous(expr) {
        return Some("`kani::assume(...)` condition is constant or vacuous");
    }
    if has_trivial_self_comparison(expr) {
        return Some("`kani::assume(...)` contains a trivial self-comparison");
    }
    if expr_contains_call(expr) {
        return Some("`kani::assume(...)` contains a function call expression");
    }
    let referenced = collect_expr_idents(expr);
    if referenced
        .iter()
        .any(|name| scope.call_bound_vars.contains(name))
    {
        return Some("`kani::assume(...)` references a variable bound from a non-`kani::any` call");
    }
    if referenced.is_empty()
        || !referenced
            .iter()
            .all(|name| scope.symbolic_vars.contains(name))
    {
        return Some(
            "`kani::assume(...)` references an unconstrained or non-symbolic variable",
        );
    }
    None
}

fn push_tuple_pat_pairs<'a>(
    pat_tuple: &'a syn::PatTuple,
    expr_tuple: &'a syn::ExprTuple,
    stack: &mut Vec<(&'a Pat, Option<&'a Expr>)>,
) {
    for (idx, sub_pat) in pat_tuple.elems.iter().enumerate() {
        stack.push((sub_pat, expr_tuple.elems.iter().nth(idx)));
    }
}

fn bind_non_ident_pat(
    pat: &Pat,
    init: Option<&Expr>,
    scope: &mut ScopeState,
    kani_any_aliases: &mut BTreeSet<String>,
) {
    let has_call = init.is_some_and(|expr| expr_has_non_kani_call(expr, kani_any_aliases));
    for name in collect_pat_idents(pat) {
        kani_any_aliases.remove(&name);
        scope.local_declared.insert(name.clone());
        clear_var_and_fields(&name, scope);
        if has_call {
            scope.call_bound_vars.insert(name);
        }
    }
}

pub(super) fn collect_pat_idents(pat: &Pat) -> Vec<String> {
    struct PatCollector {
        names: Vec<String>,
    }

    impl<'ast> Visit<'ast> for PatCollector {
        fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
            self.names.push(ident_unraw(&node.ident));
            visit::visit_pat_ident(self, node);
        }
    }

    let mut collector = PatCollector { names: Vec::new() };
    collector.visit_pat(pat);
    collector.names
}

fn push_tuple_expr_pairs<'a>(
    lhs_tuple: &'a syn::ExprTuple,
    rhs_tuple: &'a syn::ExprTuple,
    stack: &mut Vec<(&'a Expr, Option<&'a Expr>)>,
) {
    for (idx, sub_target) in lhs_tuple.elems.iter().enumerate() {
        stack.push((sub_target, rhs_tuple.elems.iter().nth(idx)));
    }
}

fn single_ident_path(expr: &Expr) -> Option<String> {
    let Expr::Path(ep) = expr else {
        return None;
    };
    if ep.qself.is_some() || ep.path.leading_colon.is_some() || ep.path.segments.len() != 1 {
        return None;
    }
    ep.path
        .segments
        .first()
        .map(|seg| ident_unraw(&seg.ident))
}

fn invalidate_target_idents(
    target: &Expr,
    rhs: Option<&Expr>,
    scope: &mut ScopeState,
    kani_any_aliases: &BTreeSet<String>,
) {
    let has_call = rhs.is_some_and(|expr| expr_has_non_kani_call(expr, kani_any_aliases));
    for name in collect_expr_idents(target) {
        scope.symbolic_vars.remove(&name);
        if has_call {
            scope.call_bound_vars.insert(name);
        }
    }
}

fn apply_field_assign(
    place: &str,
    rhs: Option<&Expr>,
    scope: &mut ScopeState,
    kani_any_aliases: &BTreeSet<String>,
) {
    clear_var_and_fields(place, scope);
    if let Some(root) = place.split('.').next() {
        scope.symbolic_vars.remove(root);
    }
    if let Some(expr) = rhs {
        apply_place_value(place, expr, scope, kani_any_aliases);
    }
}

struct PlaceBindCtx<'a> {
    scope: &'a mut ScopeState,
    aliases: &'a BTreeSet<String>,
}

fn apply_place_value(
    root_place: &str,
    root_expr: &Expr,
    scope: &mut ScopeState,
    kani_any_aliases: &BTreeSet<String>,
) {
    let mut ctx = PlaceBindCtx {
        scope,
        aliases: kani_any_aliases,
    };
    let mut stack = vec![(root_place.to_owned(), root_expr)];
    while let Some((place, expr)) = stack.pop() {
        step_place_value(place, expr, &mut stack, &mut ctx);
    }
}

fn step_place_value<'a>(
    place: String,
    expr: &'a Expr,
    stack: &mut Vec<(String, &'a Expr)>,
    ctx: &mut PlaceBindCtx<'_>,
) {
    let inner = unwrap_expr_wrappers(expr);
    if let Expr::Struct(struct_expr) = inner {
        for field in &struct_expr.fields {
            let member = member_to_string(&field.member);
            stack.push((format!("{place}.{member}"), &field.expr));
        }
        return;
    }
    if let Expr::Tuple(tuple_expr) = inner {
        for (idx, elem) in tuple_expr.elems.iter().enumerate() {
            stack.push((format!("{place}.{idx}"), elem));
        }
        return;
    }
    if is_kani_any_expr(inner, ctx.aliases) {
        ctx.scope.symbolic_vars.insert(place);
    } else if expr_has_non_kani_call(inner, ctx.aliases)
        || is_alias_of_call_bound(inner, &ctx.scope.call_bound_vars)
    {
        ctx.scope.call_bound_vars.insert(place);
    }
}

pub(super) fn clear_var_and_fields(prefix: &str, scope: &mut ScopeState) {
    let dot_prefix = format!("{prefix}.");
    scope
        .symbolic_vars
        .retain(|key| key != prefix && !key.starts_with(&dot_prefix));
    scope
        .call_bound_vars
        .retain(|key| key != prefix && !key.starts_with(&dot_prefix));
}

fn is_alias_of_call_bound(expr: &Expr, call_bound_vars: &BTreeSet<String>) -> bool {
    collect_expr_idents(expr)
        .iter()
        .any(|ident| call_bound_vars.contains(ident))
}
