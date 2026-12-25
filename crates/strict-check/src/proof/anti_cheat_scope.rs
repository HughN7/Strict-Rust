use std::collections::BTreeSet;

use syn::{Attribute, BinOp, Expr, Stmt};

use crate::output::Finding;

use super::anti_cheat_assume::{
    CallCheckCtx, ScopeState, apply_assign_target, bind_local_pat, check_call_cheat,
    collect_kani_any_aliases_from_use,
};
use super::anti_cheat_macros::{MacroScanCtx, check_meta_for_cheat, scan_macro_stream};

pub(super) struct FnBodyChecker<'a, 'ast> {
    pub rel_file: &'a str,
    pub in_kani: bool,
    pub kani_any_aliases: BTreeSet<String>,
    pub findings: &'a mut Vec<Finding>,
    pub nested_items: Vec<&'ast syn::Item>,
}

impl<'a, 'ast> FnBodyChecker<'a, 'ast> {
    pub(super) fn check_block_depth(
        &mut self,
        block: &'ast syn::Block,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        let saved_aliases = self.kani_any_aliases.clone();
        for stmt in &block.stmts {
            if let Stmt::Item(syn::Item::Use(use_item)) = stmt {
                collect_kani_any_aliases_from_use(&use_item.tree, &mut self.kani_any_aliases);
            }
        }
        for stmt in &block.stmts {
            if let Stmt::Item(item) = stmt {
                self.nested_items.push(item);
            } else if let Stmt::Expr(expr, _) = stmt {
                self.check_expr(expr, scope, depth);
            } else if let Stmt::Local(local) = stmt {
                self.check_stmt_attrs(&local.attrs);
                self.check_local_init(local, scope, depth);
            } else if let Stmt::Macro(stmt_mac) = stmt {
                self.check_stmt_attrs(&stmt_mac.attrs);
                self.scan_macro_with_scope(&stmt_mac.mac.tokens, scope);
            }
        }
        self.kani_any_aliases = saved_aliases;
    }

    fn check_stmt_attrs(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            check_meta_for_cheat(self.rel_file, attr.meta.clone(), self.findings);
        }
    }

    fn check_local_init(&mut self, local: &'ast syn::Local, scope: &mut ScopeState, depth: usize) {
        let Some(init) = &local.init else {
            bind_local_pat(&local.pat, None, scope, &self.kani_any_aliases);
            return;
        };
        self.check_expr(&init.expr, scope, depth);
        if let Some((_, diverge)) = &init.diverge {
            self.check_expr(diverge, scope, depth);
        }
        bind_local_pat(&local.pat, Some(&init.expr), scope, &self.kani_any_aliases);
    }

    fn check_expr(&mut self, expr: &'ast Expr, scope: &mut ScopeState, depth: usize) {
        if depth >= 64 {
            return;
        }
        let next_depth = depth.saturating_add(1);
        if let Expr::Call(call) = expr {
            let mut call_ctx = CallCheckCtx {
                rel_file: self.rel_file,
                in_kani: self.in_kani,
                scope,
                findings: self.findings,
            };
            check_call_cheat(&mut call_ctx, call);
            self.check_expr(&call.func, scope, next_depth);
            for arg in &call.args {
                self.check_expr(arg, scope, next_depth);
            }
            return;
        }
        if let Expr::Assign(assign) = expr {
            self.check_expr(&assign.right, scope, next_depth);
            self.check_expr(&assign.left, scope, next_depth);
            apply_assign_target(
                &assign.left,
                Some(&assign.right),
                scope,
                &self.kani_any_aliases,
            );
            return;
        }
        if let Expr::Binary(bin) = expr
            && is_compound_assign(bin.op)
        {
            self.check_expr(&bin.right, scope, next_depth);
            self.check_expr(&bin.left, scope, next_depth);
            apply_assign_target(&bin.left, None, scope, &self.kani_any_aliases);
            return;
        }
        if let Expr::Macro(mac_expr) = expr {
            self.scan_macro_with_scope(&mac_expr.mac.tokens, scope);
            return;
        }
        if self.try_check_scoped_expr(expr, scope, next_depth) {
            return;
        }
        for child in expr_direct_children(expr) {
            self.check_expr(child, scope, next_depth);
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
        if let Some((block, merge)) = scoped_block_ref(expr) {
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
            self.check_expr(&let_expr.expr, scope, depth);
            bind_local_pat(
                &let_expr.pat,
                Some(&let_expr.expr),
                scope,
                &self.kani_any_aliases,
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
            let mut arm_child = scope.child_scope();
            bind_local_pat(&arm.pat, None, &mut arm_child, &self.kani_any_aliases);
            if let Some((_, guard)) = &arm.guard {
                self.check_expr(guard, &mut arm_child, depth);
            }
            self.check_expr(&arm.body, &mut arm_child, depth);
            scope.merge_child_reassignments(&arm_child);
        }
    }

    fn check_for_expr(
        &mut self,
        for_expr: &'ast syn::ExprForLoop,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        self.check_expr(&for_expr.expr, scope, depth);
        let mut child = scope.child_scope();
        bind_local_pat(&for_expr.pat, None, &mut child, &self.kani_any_aliases);
        self.check_block_depth(&for_expr.body, &mut child, depth);
        scope.merge_child_reassignments(&child);
    }

    fn check_closure_expr(
        &mut self,
        closure: &'ast syn::ExprClosure,
        scope: &mut ScopeState,
        depth: usize,
    ) {
        let mut child = scope.child_scope();
        for input in &closure.inputs {
            bind_local_pat(input, None, &mut child, &self.kani_any_aliases);
        }
        self.check_expr(&closure.body, &mut child, depth);
        scope.merge_child_reassignments(&child);
    }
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

fn scoped_block_ref(expr: &Expr) -> Option<(&syn::Block, bool)> {
    if let Expr::Block(node) = expr {
        return Some((&node.block, true));
    }
    if let Expr::Unsafe(node) = expr {
        return Some((&node.block, true));
    }
    if let Expr::Loop(node) = expr {
        return Some((&node.body, true));
    }
    if let Expr::Async(node) = expr {
        return Some((&node.block, false));
    }
    if let Expr::TryBlock(node) = expr {
        return Some((&node.block, false));
    }
    if let Expr::Const(node) = expr {
        return Some((&node.block, false));
    }
    None
}

fn expr_direct_children(expr: &Expr) -> Vec<&Expr> {
    let mut out = Vec::new();
    collect_unary_or_wrapper_children(expr, &mut out);
    collect_compound_children(expr, &mut out);
    out
}

fn collect_unary_or_wrapper_children<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    if let Expr::Unary(node) = expr {
        out.push(&node.expr);
    } else if let Expr::Paren(node) = expr {
        out.push(&node.expr);
    } else if let Expr::Group(node) = expr {
        out.push(&node.expr);
    } else if let Expr::Cast(node) = expr {
        out.push(&node.expr);
    } else if let Expr::Reference(node) = expr {
        out.push(&node.expr);
    } else if let Expr::RawAddr(node) = expr {
        out.push(&node.expr);
    } else if let Expr::Field(node) = expr {
        out.push(&node.base);
    } else if let Expr::Try(node) = expr {
        out.push(&node.expr);
    } else if let Expr::Await(node) = expr {
        out.push(&node.base);
    } else if let Expr::Return(node) = expr
        && let Some(val) = &node.expr
    {
        out.push(val);
    } else if let Expr::Break(node) = expr
        && let Some(val) = &node.expr
    {
        out.push(val);
    } else if let Expr::Yield(node) = expr
        && let Some(val) = &node.expr
    {
        out.push(val);
    }
}

fn collect_compound_children<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    if let Expr::Binary(node) = expr {
        out.push(&node.left);
        out.push(&node.right);
    } else if let Expr::Index(node) = expr {
        out.push(&node.expr);
        out.push(&node.index);
    } else if let Expr::MethodCall(node) = expr {
        out.push(&node.receiver);
        out.extend(node.args.iter());
    } else if let Expr::Tuple(node) = expr {
        out.extend(node.elems.iter());
    } else if let Expr::Array(node) = expr {
        out.extend(node.elems.iter());
    } else if let Expr::Struct(node) = expr {
        out.extend(node.fields.iter().map(|field| &field.expr));
        out.extend(node.rest.as_deref());
    } else if let Expr::Repeat(node) = expr {
        out.push(&node.expr);
        out.push(&node.len);
    } else if let Expr::Range(node) = expr {
        out.extend(node.start.as_deref());
        out.extend(node.end.as_deref());
    }
}

fn is_compound_assign(op: BinOp) -> bool {
    matches!(
        op,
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
}
