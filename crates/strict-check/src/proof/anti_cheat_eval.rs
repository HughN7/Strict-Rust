use std::collections::BTreeSet;

use syn::visit::{self, Visit};
use syn::{BinOp, Expr, Lit, Pat, UnOp};

use super::anti_cheat_contradict::has_contradiction;
use super::shared::{
    expr_structurally_equal, ident_unraw, syn_path_normalized, unwrap_expr_wrappers,
};

pub(super) fn is_constant_or_vacuous(expr: &Expr) -> bool {
    let inner = unwrap_expr_wrappers(expr);
    if contains_disallowed_subexpr(inner) || is_literal_only_expr(inner) {
        return true;
    }
    if !matches!(eval_const_bool(inner, 0), EvalBool::Unknown) {
        return true;
    }
    let Expr::Binary(bin) = inner else {
        return false;
    };
    if matches!(bin.op, BinOp::And(_)) {
        let mut conjuncts = Vec::new();
        collect_conjuncts(inner, &mut conjuncts);
        return has_false_conjunct(&conjuncts) || has_contradiction(&conjuncts);
    }
    if matches!(bin.op, BinOp::Or(_)) {
        return has_vacuous_disjunct(inner);
    }
    false
}

pub(super) fn expr_contains_call(expr: &Expr) -> bool {
    struct CallFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for CallFinder {
        fn visit_expr_call(&mut self, _node: &'ast syn::ExprCall) {
            self.found = true;
        }

        fn visit_expr_method_call(&mut self, _node: &'ast syn::ExprMethodCall) {
            self.found = true;
        }
    }

    let mut finder = CallFinder { found: false };
    finder.visit_expr(expr);
    finder.found
}

pub(super) fn collect_expr_idents(expr: &Expr) -> BTreeSet<String> {
    struct IdentCollector {
        names: BTreeSet<String>,
        field_roots: BTreeSet<String>,
    }

    impl<'ast> Visit<'ast> for IdentCollector {
        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if node.qself.is_none()
                && node.path.leading_colon.is_none()
                && node.path.segments.len() == 1
                && let Some(seg) = node.path.segments.first()
            {
                self.names.insert(ident_unraw(&seg.ident));
            }
            visit::visit_expr_path(self, node);
        }

        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if let Some(chain) = collect_expr_field_chain(node) {
                if let Some(root) = chain.split('.').next() {
                    self.field_roots.insert(root.to_owned());
                }
                self.names.insert(chain);
                return;
            }
            visit::visit_expr_field(self, node);
        }
    }

    let mut collector = IdentCollector {
        names: BTreeSet::new(),
        field_roots: BTreeSet::new(),
    };
    collector.visit_expr(expr);
    for root in collector.field_roots {
        collector.names.remove(&root);
    }
    collector.names
}

pub(super) fn is_kani_any_expr(expr: &Expr, kani_any_aliases: &BTreeSet<String>) -> bool {
    let Expr::Call(call) = unwrap_expr_wrappers(expr) else {
        return false;
    };
    let Expr::Path(ep) = unwrap_expr_wrappers(&call.func) else {
        return false;
    };
    is_kani_any_path(ep, kani_any_aliases)
}

pub(super) fn expr_has_non_kani_call(expr: &Expr, kani_any_aliases: &BTreeSet<String>) -> bool {
    struct CallChecker<'a> {
        aliases: &'a BTreeSet<String>,
        found: bool,
    }

    impl<'ast> Visit<'ast> for CallChecker<'_> {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            let is_kani_any = matches!(
                unwrap_expr_wrappers(&node.func),
                Expr::Path(ep) if is_kani_any_path(ep, self.aliases)
            );
            if !is_kani_any {
                self.found = true;
            }
            visit::visit_expr_call(self, node);
        }

        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            self.found = true;
            visit::visit_expr_method_call(self, node);
        }
    }

    let mut checker = CallChecker {
        aliases: kani_any_aliases,
        found: false,
    };
    checker.visit_expr(expr);
    checker.found
}

fn is_kani_any_path(ep: &syn::ExprPath, kani_any_aliases: &BTreeSet<String>) -> bool {
    if ep.qself.is_some() {
        return false;
    }
    if syn_path_normalized(&ep.path) == "kani::any" {
        return true;
    }
    ep.path.leading_colon.is_none()
        && ep.path.segments.len() == 1
        && ep
            .path
            .segments
            .first()
            .is_some_and(|seg| kani_any_aliases.contains(&ident_unraw(&seg.ident)))
}

pub(super) fn unwrap_pat_wrappers(mut pat: &Pat) -> &Pat {
    loop {
        if let Pat::Type(inner) = pat {
            pat = &inner.pat;
        } else if let Pat::Paren(inner) = pat {
            pat = &inner.pat;
        } else if let Pat::Reference(inner) = pat {
            pat = &inner.pat;
        } else {
            return pat;
        }
    }
}

fn has_false_conjunct(conjuncts: &[&Expr]) -> bool {
    conjuncts.iter().any(|expr| {
        matches!(
            eval_const_bool(expr, 0),
            EvalBool::Known(false) | EvalBool::DepthExceeded
        )
    })
}

fn has_vacuous_disjunct(root: &Expr) -> bool {
    let mut stack = vec![root];
    while let Some(current) = stack.pop() {
        let inner = unwrap_expr_wrappers(current);
        if matches!(
            eval_const_bool(inner, 0),
            EvalBool::Known(true) | EvalBool::DepthExceeded
        ) || has_trivial_self_comparison(inner)
        {
            return true;
        }
        if let Expr::Binary(bin) = inner
            && matches!(bin.op, BinOp::Or(_))
        {
            stack.push(&bin.left);
            stack.push(&bin.right);
        }
    }
    false
}

pub(super) fn collect_expr_field_chain(field: &syn::ExprField) -> Option<String> {
    let mut parts = vec![member_to_string(&field.member)];
    let mut cur = unwrap_expr_wrappers(&field.base);
    while let Expr::Field(inner) = cur {
        parts.push(member_to_string(&inner.member));
        cur = unwrap_expr_wrappers(&inner.base);
    }
    let Expr::Path(ep) = cur else {
        return None;
    };
    if ep.qself.is_some() || ep.path.leading_colon.is_some() || ep.path.segments.len() != 1 {
        return None;
    }
    let root = ident_unraw(&ep.path.segments.first()?.ident);
    parts.push(root);
    parts.reverse();
    Some(parts.join("."))
}

pub(super) fn member_to_string(member: &syn::Member) -> String {
    match member {
        syn::Member::Named(ident) => ident_unraw(ident),
        syn::Member::Unnamed(idx) => idx.index.to_string(),
    }
}

fn collect_conjuncts<'a>(root: &'a Expr, out: &mut Vec<&'a Expr>) {
    let mut stack = vec![root];
    while let Some(current) = stack.pop() {
        let inner = unwrap_expr_wrappers(current);
        if let Expr::Binary(bin) = inner
            && matches!(bin.op, BinOp::And(_))
        {
            stack.push(&bin.right);
            stack.push(&bin.left);
        } else {
            out.push(inner);
        }
    }
}

pub(super) fn has_trivial_self_comparison(expr: &Expr) -> bool {
    struct SelfCmpFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for SelfCmpFinder {
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if is_self_canceling_or_cmp_binop(node.op)
                && expr_structurally_equal(&node.left, &node.right)
            {
                self.found = true;
            }
            visit::visit_expr_binary(self, node);
        }
    }

    let mut finder = SelfCmpFinder { found: false };
    finder.visit_expr(expr);
    finder.found
}

fn contains_disallowed_subexpr(expr: &Expr) -> bool {
    struct DisallowedFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for DisallowedFinder {
        fn visit_expr(&mut self, node: &'ast Expr) {
            if matches!(
                node,
                Expr::Block(_) | Expr::Unsafe(_) | Expr::Const(_) | Expr::Async(_)
                    | Expr::TryBlock(_) | Expr::If(_) | Expr::Match(_) | Expr::Loop(_)
                    | Expr::While(_) | Expr::ForLoop(_) | Expr::Closure(_) | Expr::Let(_)
                    | Expr::Macro(_)
            ) {
                self.found = true;
                return;
            }
            visit::visit_expr(self, node);
        }
    }

    let mut finder = DisallowedFinder { found: false };
    finder.visit_expr(expr);
    finder.found
}

fn is_literal_only_expr(root: &Expr) -> bool {
    let mut stack = vec![root];
    while let Some(current) = stack.pop() {
        let inner = unwrap_expr_wrappers(current);
        if matches!(inner, Expr::Lit(_)) {
            continue;
        }
        if let Expr::Unary(un) = inner {
            stack.push(&un.expr);
        } else if let Expr::Binary(bin) = inner {
            stack.push(&bin.left);
            stack.push(&bin.right);
        } else if let Expr::Cast(cast) = inner {
            stack.push(&cast.expr);
        } else {
            return false;
        }
    }
    true
}

enum EvalBool {
    Known(bool),
    Unknown,
    DepthExceeded,
}

pub(super) enum EvalInt {
    Known(i128),
    Unknown,
    DepthExceeded,
}

enum BoolOp<'a> {
    Eval(&'a Expr, usize),
    Not,
    And,
    Or,
}

enum IntOp<'a> {
    Eval(&'a Expr, usize),
    Neg,
    Bin(BinOp),
}

fn eval_const_bool(root: &Expr, _initial_depth: usize) -> EvalBool {
    let mut work = vec![BoolOp::Eval(root, 0)];
    let mut vals: Vec<EvalBool> = Vec::new();
    while let Some(step) = work.pop() {
        let BoolOp::Eval(expr, depth) = step else {
            apply_bool_op(step, &mut vals);
            continue;
        };
        if depth >= 32 {
            return EvalBool::DepthExceeded;
        }
        push_bool_eval(expr, depth.saturating_add(1), &mut work, &mut vals);
    }
    vals.pop().unwrap_or(EvalBool::Unknown)
}

fn apply_bool_op(step: BoolOp<'_>, vals: &mut Vec<EvalBool>) {
    if matches!(step, BoolOp::Not) {
        let top = vals.pop().unwrap_or(EvalBool::Unknown);
        vals.push(match top {
            EvalBool::Known(flag) => EvalBool::Known(!flag),
            EvalBool::DepthExceeded => EvalBool::DepthExceeded,
            EvalBool::Unknown => EvalBool::Unknown,
        });
        return;
    }
    let right = vals.pop().unwrap_or(EvalBool::Unknown);
    let left = vals.pop().unwrap_or(EvalBool::Unknown);
    let is_and = matches!(step, BoolOp::And);
    vals.push(combine_bool_pair(is_and, left, right));
}

fn push_bool_eval<'a>(
    expr: &'a Expr,
    next_depth: usize,
    work: &mut Vec<BoolOp<'a>>,
    vals: &mut Vec<EvalBool>,
) {
    let inner = unwrap_expr_wrappers(expr);
    if let Expr::Lit(expr_lit) = inner
        && let Lit::Bool(bool_lit) = &expr_lit.lit
    {
        vals.push(EvalBool::Known(bool_lit.value));
        return;
    }
    if let Expr::Unary(un) = inner
        && matches!(un.op, UnOp::Not(_))
    {
        work.push(BoolOp::Not);
        work.push(BoolOp::Eval(&un.expr, next_depth));
        return;
    }
    let Expr::Binary(bin) = inner else {
        vals.push(EvalBool::Unknown);
        return;
    };
    if matches!(bin.op, BinOp::And(_)) {
        work.push(BoolOp::And);
        work.push(BoolOp::Eval(&bin.right, next_depth));
        work.push(BoolOp::Eval(&bin.left, next_depth));
    } else if matches!(bin.op, BinOp::Or(_)) {
        work.push(BoolOp::Or);
        work.push(BoolOp::Eval(&bin.right, next_depth));
        work.push(BoolOp::Eval(&bin.left, next_depth));
    } else if matches!(
        bin.op,
        BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)
    ) {
        vals.push(match (eval_lit_int(&bin.left, 0), eval_lit_int(&bin.right, 0)) {
            (EvalInt::DepthExceeded, _) | (_, EvalInt::DepthExceeded) => EvalBool::DepthExceeded,
            (EvalInt::Known(lv), EvalInt::Known(rv)) => EvalBool::Known(compare_i128(bin.op, lv, rv)),
            _ => EvalBool::Unknown,
        });
    } else {
        vals.push(EvalBool::Unknown);
    }
}

fn combine_bool_pair(is_and: bool, left: EvalBool, right: EvalBool) -> EvalBool {
    match (left, right) {
        (EvalBool::DepthExceeded, _) | (_, EvalBool::DepthExceeded) => EvalBool::DepthExceeded,
        (EvalBool::Known(lv), EvalBool::Known(rv)) => {
            EvalBool::Known(if is_and { lv && rv } else { lv || rv })
        }
        _ => EvalBool::Unknown,
    }
}

pub(super) fn eval_lit_int(root: &Expr, _initial_depth: usize) -> EvalInt {
    let mut work = vec![IntOp::Eval(root, 0)];
    let mut vals: Vec<EvalInt> = Vec::new();
    while let Some(step) = work.pop() {
        let IntOp::Eval(expr, depth) = step else {
            apply_int_step(step, &mut vals);
            continue;
        };
        if depth >= 32 {
            return EvalInt::DepthExceeded;
        }
        push_int_eval(expr, depth.saturating_add(1), &mut work, &mut vals);
    }
    vals.pop().unwrap_or(EvalInt::Unknown)
}

fn apply_int_step(step: IntOp<'_>, vals: &mut Vec<EvalInt>) {
    if matches!(step, IntOp::Neg) {
        apply_int_neg(vals);
        return;
    }
    let IntOp::Bin(op) = step else {
        return;
    };
    let right_val = vals.pop().unwrap_or(EvalInt::Unknown);
    let left_val = vals.pop().unwrap_or(EvalInt::Unknown);
    if matches!(left_val, EvalInt::DepthExceeded) || matches!(right_val, EvalInt::DepthExceeded) {
        vals.push(EvalInt::DepthExceeded);
        return;
    }
    if matches!(op, BinOp::Mul(_) | BinOp::BitAnd(_))
        && (matches!(left_val, EvalInt::Known(0)) || matches!(right_val, EvalInt::Known(0)))
    {
        vals.push(EvalInt::Known(0));
        return;
    }
    let (EvalInt::Known(left), EvalInt::Known(right)) = (left_val, right_val) else {
        vals.push(EvalInt::Unknown);
        return;
    };
    vals.push(eval_int_binop(op, left, right).map_or(EvalInt::Unknown, EvalInt::Known));
}

fn apply_int_neg(vals: &mut Vec<EvalInt>) {
    let top = vals.pop().unwrap_or(EvalInt::Unknown);
    vals.push(match top {
        EvalInt::Known(val) => val.checked_neg().map_or(EvalInt::Unknown, EvalInt::Known),
        EvalInt::DepthExceeded => EvalInt::DepthExceeded,
        EvalInt::Unknown => EvalInt::Unknown,
    });
}

fn push_int_eval<'a>(
    expr: &'a Expr,
    next_depth: usize,
    work: &mut Vec<IntOp<'a>>,
    vals: &mut Vec<EvalInt>,
) {
    let inner = unwrap_expr_wrappers(expr);
    if let Expr::Lit(expr_lit) = inner
        && let Lit::Int(int_lit) = &expr_lit.lit
    {
        vals.push(
            int_lit
                .base10_parse::<i128>()
                .map_or(EvalInt::Unknown, EvalInt::Known),
        );
        return;
    }
    if let Expr::Unary(un) = inner
        && matches!(un.op, UnOp::Neg(_))
    {
        work.push(IntOp::Neg);
        work.push(IntOp::Eval(&un.expr, next_depth));
        return;
    }
    let Expr::Binary(bin) = inner else {
        vals.push(EvalInt::Unknown);
        return;
    };
    work.push(IntOp::Bin(bin.op));
    work.push(IntOp::Eval(&bin.right, next_depth));
    work.push(IntOp::Eval(&bin.left, next_depth));
}

fn eval_int_binop(op: BinOp, left: i128, right: i128) -> Option<i128> {
    if matches!(op, BinOp::Add(_)) {
        left.checked_add(right)
    } else if matches!(op, BinOp::Sub(_)) {
        left.checked_sub(right)
    } else if matches!(op, BinOp::Mul(_)) {
        left.checked_mul(right)
    } else if matches!(op, BinOp::BitAnd(_)) {
        Some(left & right)
    } else if matches!(op, BinOp::BitOr(_)) {
        Some(left | right)
    } else if matches!(op, BinOp::BitXor(_)) {
        Some(left ^ right)
    } else {
        None
    }
}

fn is_self_canceling_or_cmp_binop(op: BinOp) -> bool {
    matches!(
        op,
        BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_)
            | BinOp::Ge(_) | BinOp::BitXor(_) | BinOp::Sub(_) | BinOp::Div(_) | BinOp::Rem(_)
    )
}

fn compare_i128(op: BinOp, left: i128, right: i128) -> bool {
    if matches!(op, BinOp::Eq(_)) {
        left == right
    } else if matches!(op, BinOp::Ne(_)) {
        left != right
    } else if matches!(op, BinOp::Lt(_)) {
        left < right
    } else if matches!(op, BinOp::Le(_)) {
        left <= right
    } else if matches!(op, BinOp::Gt(_)) {
        left > right
    } else if matches!(op, BinOp::Ge(_)) {
        left >= right
    } else {
        false
    }
}
