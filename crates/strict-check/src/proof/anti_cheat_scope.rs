use std::collections::{BTreeMap, BTreeSet};

use syn::{BinOp, Expr, Stmt};

use crate::output::Finding;

use super::anti_cheat_assume::{
    CallCheckCtx, ScopeState, apply_assign_target, bind_local_pat, check_call_cheat,
    clear_var_and_fields,
};
use super::anti_cheat_eval::collect_expr_idents;
use super::anti_cheat_helpers::{CallCheckInput, HelperTable, is_admit_or_assume_path};
use super::anti_cheat_macros::{MacroScanCtx, scan_macro_stream};
use super::anti_cheat_types::{check_attrs_for_cheat, check_non_call_path};
use super::shared::emit_cheat;

pub(super) struct NestedItem<'ast> {
    pub item: &'ast syn::Item,
    pub in_kani: bool,
    pub helper_aliases: BTreeMap<String, String>,
    pub kani_any_aliases: BTreeSet<String>,
}

pub(super) struct FnBodyChecker<'a, 'ast> {
    pub rel_file: &'a str,
    pub caller_name: String,
    pub in_kani: bool,
    pub kani_any_aliases: BTreeSet<String>,
    pub helpers: &'a mut HelperTable,
    pub findings: &'a mut Vec<Finding>,
    pub nested_items: Vec<NestedItem<'ast>>,
}

impl<'a, 'ast> FnBodyChecker<'a, 'ast> {
    pub(super) fn check_block_depth(
        &mut self,
        block: &'ast syn::Block,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        let saved_aliases = self.kani_any_aliases.clone();
        let saved_helper_aliases = self.helpers.snapshot_aliases();
        for stmt in &block.stmts {
            if let Stmt::Item(item) = stmt {
                super::anti_cheat_types::handle_block_item_stmt(self, item);
            }
        }
        for stmt in &block.stmts {
            self.check_stmt(stmt, scope, depth);
        }
        self.helpers.restore_aliases(saved_helper_aliases);
        self.kani_any_aliases = saved_aliases;
    }

    fn check_stmt(&mut self, stmt: &'ast Stmt, scope: &mut ScopeState, depth: usize) {
        match stmt {
            Stmt::Item(item) => self.nested_items.push(NestedItem {
                item,
                in_kani: self.in_kani,
                helper_aliases: self.helpers.snapshot_aliases(),
                kani_any_aliases: self.kani_any_aliases.clone(),
            }),
            Stmt::Expr(expr, _) => self.check_expr(expr, scope, depth),
            Stmt::Local(local) => {
                check_attrs_for_cheat(self.rel_file, &local.attrs, self.findings);
                let prev = self.in_kani;
                if super::anti_cheat_macros::has_kani_context_attr(&local.attrs) {
                    self.in_kani = true;
                }
                self.check_local_init(local, scope, depth);
                self.in_kani = prev;
            }
            Stmt::Macro(stmt_mac) => {
                check_attrs_for_cheat(self.rel_file, &stmt_mac.attrs, self.findings);
                let prev = self.in_kani;
                if super::anti_cheat_macros::has_kani_context_attr(&stmt_mac.attrs) {
                    self.in_kani = true;
                }
                super::anti_cheat_macros::check_non_literal_include(
                    self.rel_file,
                    &stmt_mac.mac,
                    self.findings,
                );
                self.scan_macro_with_scope(&stmt_mac.mac.tokens, scope);
                self.in_kani = prev;
            }
        }
    }

    fn check_local_init(&mut self, local: &'ast syn::Local, scope: &mut ScopeState, depth: usize) {
        self.check_pat_type_nodes(&local.pat, scope, depth);
        let Some(init) = &local.init else {
            bind_local_pat(&local.pat, None, scope, &mut self.kani_any_aliases);
            return;
        };
        self.check_expr(&init.expr, scope, depth);
        if let Some((_, diverge)) = &init.diverge {
            self.check_expr(diverge, scope, depth);
        }
        bind_local_pat(&local.pat, Some(&init.expr), scope, &mut self.kani_any_aliases);
    }

    fn check_expr(&mut self, expr: &'ast Expr, scope: &mut ScopeState, depth: usize) {
        if depth >= 64 {
            emit_cheat(
                self.findings,
                self.rel_file,
                proc_macro2::Span::call_site(),
                "expression nesting exceeds maximum anti-cheat analysis depth (64)",
            );
            return;
        }
        let next_depth = depth.saturating_add(1);
        let prev_kani = self.in_kani;
        if super::anti_cheat_macros::has_kani_context_attr(crate::hardened::expr_attrs(expr)) {
            self.in_kani = true;
        }
        self.dispatch_expr(expr, scope, next_depth);
        self.in_kani = prev_kani;
    }

    fn dispatch_expr(&mut self, expr: &'ast Expr, scope: &mut ScopeState, next_depth: usize) {
        if let Expr::Call(call) = expr {
            self.check_call_expr(call, scope, next_depth);
            return;
        }
        if let Expr::Path(ep) = expr {
            let (macros, exprs) =
                super::anti_cheat_macros::collect_path_type_macros_and_exprs(
                    ep.qself.as_ref(),
                    &ep.path,
                );
            self.check_type_nodes(macros, exprs, scope, next_depth);
            check_non_call_path(self.rel_file, self.helpers, ep, self.findings);
            return;
        }
        if let Expr::Reference(ref_expr) = expr {
            self.check_ref_expr(ref_expr, scope, next_depth);
            return;
        }
        if let Expr::RawAddr(raw_expr) = expr {
            self.check_raw_addr_expr(raw_expr, scope, next_depth);
            return;
        }
        self.check_other_expr(expr, scope, next_depth);
    }

    fn check_raw_addr_expr(
        &mut self,
        raw_expr: &'ast syn::ExprRawAddr,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        if matches!(raw_expr.mutability, syn::PointerMutability::Mut(_)) {
            for ident in collect_expr_idents(&raw_expr.expr) {
                clear_var_and_fields(&ident, scope);
            }
        }
        self.check_expr(&raw_expr.expr, scope, depth);
    }

    fn check_ref_expr(
        &mut self,
        ref_expr: &'ast syn::ExprReference,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        if ref_expr.mutability.is_some() {
            for ident in collect_expr_idents(&ref_expr.expr) {
                clear_var_and_fields(&ident, scope);
            }
        }
        self.check_expr(&ref_expr.expr, scope, depth);
    }

    fn check_call_expr(&mut self, call: &'ast syn::ExprCall, scope: &mut ScopeState, depth: usize) {
        let mut call_ctx = CallCheckCtx {
            rel_file: self.rel_file,
            in_kani: self.in_kani,
            scope,
            findings: self.findings,
        };
        check_call_cheat(&mut call_ctx, call);
        if self.in_kani {
            let helper_ctx = CallCheckInput {
                rel_file: self.rel_file,
                caller_name: &self.caller_name,
                symbolic_vars: &scope.symbolic_vars,
            };
            self.helpers.record_call(&helper_ctx, call, self.findings);
        }
        if !matches!(&*call.func, Expr::Path(_)) {
            self.check_expr(&call.func, scope, depth);
        } else if let Expr::Path(ep) = &*call.func {
            let (macros, exprs) =
                super::anti_cheat_macros::collect_path_type_macros_and_exprs(
                    ep.qself.as_ref(),
                    &ep.path,
                );
            self.check_type_nodes(macros, exprs, scope, depth);
            if ep.qself.is_some()
                && let Some(norm) = is_admit_or_assume_path(ep)
            {
                emit_cheat(
                    self.findings,
                    self.rel_file,
                    proc_macro2::Span::call_site(),
                    format!("UFCS call to `{norm}` is forbidden"),
                );
            }
        }
        for arg in &call.args {
            self.check_expr(arg, scope, depth);
        }
    }

    fn check_other_expr(&mut self, expr: &'ast Expr, scope: &mut ScopeState, next_depth: usize) {
        if try_check_assign_or_cast(self, expr, scope, next_depth) {
            return;
        }
        if let Expr::Macro(mac_expr) = expr {
            super::anti_cheat_macros::check_non_literal_include(
                self.rel_file,
                &mac_expr.mac,
                self.findings,
            );
            self.scan_macro_with_scope(&mac_expr.mac.tokens, scope);
            return;
        }
        if let Expr::MethodCall(mcall) = expr {
            self.check_method_call_node(mcall, scope, next_depth);
        }
        if self.try_check_scoped_expr(expr, scope, next_depth) {
            return;
        }
        for child in super::anti_cheat_helpers::expr_direct_children(expr) {
            self.check_expr(child, scope, next_depth);
        }
    }

    fn check_method_call_node(
        &mut self,
        mcall: &'ast syn::ExprMethodCall,
        scope: &mut ScopeState,
        next_depth: usize,
    ) {
        if let Some(turbofish) = &mcall.turbofish {
            let (macros, exprs) =
                super::anti_cheat_macros::collect_turbofish_macros_and_exprs(turbofish);
            self.check_type_nodes(macros, exprs, scope, next_depth);
        }
        if self.in_kani {
            let helper_ctx = CallCheckInput {
                rel_file: self.rel_file,
                caller_name: &self.caller_name,
                symbolic_vars: &scope.symbolic_vars,
            };
            self.helpers
                .record_method_call(&helper_ctx, mcall, self.findings);
        }
    }

    fn check_pat_type_nodes(
        &mut self,
        pat: &'ast syn::Pat,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        let (macros, exprs) = super::anti_cheat_macros::collect_pat_type_macros_and_exprs(pat);
        self.check_type_nodes(macros, exprs, scope, depth);
    }

    pub(super) fn check_type_nodes(
        &mut self,
        macros: Vec<&'ast syn::Macro>,
        exprs: Vec<&'ast syn::Expr>,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        for mac in macros {
            super::anti_cheat_macros::check_non_literal_include(
                self.rel_file,
                mac,
                self.findings,
            );
            self.scan_macro_with_scope(&mac.tokens, scope);
        }
        for expr in exprs {
            self.check_expr(expr, scope, depth);
        }
    }

    fn scan_macro_with_scope(&mut self, tokens: &proc_macro2::TokenStream, scope: &ScopeState) {
        let mut mac_ctx = MacroScanCtx {
            rel_file: self.rel_file,
            in_kani: self.in_kani,
            scope,
            is_macro_def: false,
            findings: self.findings,
        };
        scan_macro_stream(&mut mac_ctx, tokens);
    }

    fn try_check_scoped_expr(
        &mut self,
        expr: &'ast Expr,
        scope: &mut ScopeState,
        depth: usize,
    ) -> bool {
        if let Some((block, merge)) = super::anti_cheat_macros::scoped_block_ref(expr) {
            let mut child = scope.child_scope();
            self.check_block_depth(block, &mut child, depth);
            if merge {
                scope.merge_child_reassignments(&child);
            }
            return true;
        }
        if let Expr::If(if_expr) = expr {
            self.check_if_expr(if_expr, scope, depth);
            return true;
        }
        if let Expr::Match(match_expr) = expr {
            self.check_match_expr(match_expr, scope, depth);
            return true;
        }
        if let Expr::While(while_expr) = expr {
            self.check_expr(&while_expr.cond, scope, depth);
            let mut child = scope.child_scope();
            self.check_block_depth(&while_expr.body, &mut child, depth);
            scope.merge_child_reassignments(&child);
            return true;
        }
        if let Expr::ForLoop(for_expr) = expr {
            self.check_for_expr(for_expr, scope, depth);
            return true;
        }
        if let Expr::Closure(closure) = expr {
            self.check_closure_expr(closure, scope, depth);
            return true;
        }
        if let Expr::Let(let_expr) = expr {
            self.check_pat_type_nodes(&let_expr.pat, scope, depth);
            self.check_expr(&let_expr.expr, scope, depth);
            bind_local_pat(
                &let_expr.pat,
                Some(&let_expr.expr),
                scope,
                &mut self.kani_any_aliases,
            );
            return true;
        }
        false
    }

    fn check_if_expr(&mut self, if_expr: &'ast syn::ExprIf, scope: &mut ScopeState, depth: usize) {
        self.check_expr(&if_expr.cond, scope, depth);
        let mut then_child = scope.child_scope();
        self.check_block_depth(&if_expr.then_branch, &mut then_child, depth);
        scope.merge_child_reassignments(&then_child);
        if let Some((_, else_expr)) = &if_expr.else_branch {
            let mut else_child = scope.child_scope();
            self.check_expr(else_expr, &mut else_child, depth);
            scope.merge_child_reassignments(&else_child);
        }
    }

    fn check_match_expr(
        &mut self,
        match_expr: &'ast syn::ExprMatch,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        self.check_expr(&match_expr.expr, scope, depth);
        for arm in &match_expr.arms {
            let saved_aliases = self.kani_any_aliases.clone();
            let mut arm_child = scope.child_scope();
            self.check_pat_type_nodes(&arm.pat, &mut arm_child, depth);
            bind_local_pat(
                &arm.pat,
                Some(&match_expr.expr),
                &mut arm_child,
                &mut self.kani_any_aliases,
            );
            if let Some((_, guard)) = &arm.guard {
                self.check_expr(guard, &mut arm_child, depth);
            }
            self.check_expr(&arm.body, &mut arm_child, depth);
            scope.merge_child_reassignments(&arm_child);
            self.kani_any_aliases = saved_aliases;
        }
    }

    fn check_for_expr(
        &mut self,
        for_expr: &'ast syn::ExprForLoop,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        self.check_expr(&for_expr.expr, scope, depth);
        let saved_aliases = self.kani_any_aliases.clone();
        let mut child = scope.child_scope();
        self.check_pat_type_nodes(&for_expr.pat, &mut child, depth);
        bind_local_pat(&for_expr.pat, None, &mut child, &mut self.kani_any_aliases);
        self.check_block_depth(&for_expr.body, &mut child, depth);
        scope.merge_child_reassignments(&child);
        self.kani_any_aliases = saved_aliases;
    }

    fn check_closure_expr(
        &mut self,
        closure: &'ast syn::ExprClosure,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        let saved_aliases = self.kani_any_aliases.clone();
        let mut child = scope.child_scope();
        for input in &closure.inputs {
            self.check_pat_type_nodes(input, &mut child, depth);
            bind_local_pat(input, None, &mut child, &mut self.kani_any_aliases);
        }
        if let syn::ReturnType::Type(_, out_ty) = &closure.output {
            let (macros, exprs) = super::anti_cheat_macros::collect_type_macros_and_exprs(out_ty);
            self.check_type_nodes(macros, exprs, &mut child, depth);
        }
        self.check_expr(&closure.body, &mut child, depth);
        scope.merge_child_reassignments(&child);
        self.kani_any_aliases = saved_aliases;
    }
}

fn try_check_assign_or_cast<'ast>(
    checker: &mut FnBodyChecker<'_, 'ast>,
    expr: &'ast Expr,
    scope: &mut ScopeState,
    next_depth: usize,
) -> bool {
    if let Expr::Assign(assign) = expr {
        checker.check_expr(&assign.right, scope, next_depth);
        checker.check_expr(&assign.left, scope, next_depth);
        apply_assign_target(
            &assign.left,
            Some(&assign.right),
            scope,
            &checker.kani_any_aliases,
        );
        return true;
    }
    if let Expr::Binary(bin) = expr
        && matches!(
            bin.op,
            BinOp::AddAssign(_)
                | BinOp::SubAssign(_)
                | BinOp::MulAssign(_)
                | BinOp::DivAssign(_)
                | BinOp::RemAssign(_)
                | BinOp::BitXorAssign(_)
                | BinOp::BitAndAssign(_)
                | BinOp::BitOrAssign(_)
                | BinOp::ShlAssign(_)
                | BinOp::ShrAssign(_)
        )
    {
        checker.check_expr(&bin.right, scope, next_depth);
        checker.check_expr(&bin.left, scope, next_depth);
        apply_assign_target(&bin.left, None, scope, &checker.kani_any_aliases);
        return true;
    }
    if let Expr::Cast(cast_expr) = expr {
        let (macros, exprs) =
            super::anti_cheat_macros::collect_type_macros_and_exprs(&cast_expr.ty);
        checker.check_type_nodes(macros, exprs, scope, next_depth);
        checker.check_expr(&cast_expr.expr, scope, next_depth);
        return true;
    }
    if let Expr::Struct(struct_expr) = expr {
        let (macros, exprs) = super::anti_cheat_macros::collect_path_type_macros_and_exprs(
            struct_expr.qself.as_ref(),
            &struct_expr.path,
        );
        checker.check_type_nodes(macros, exprs, scope, next_depth);
        for field in &struct_expr.fields {
            checker.check_expr(&field.expr, scope, next_depth);
        }
        if let Some(rest) = &struct_expr.rest {
            checker.check_expr(rest, scope, next_depth);
        }
        return true;
    }
    false
}
