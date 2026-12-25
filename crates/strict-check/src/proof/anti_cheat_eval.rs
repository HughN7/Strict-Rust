use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{BinOp, Expr, Lit, Pat, UnOp};

use super::shared::{expr_structurally_equal, syn_path_normalized, unwrap_expr_wrappers};

pub(super) fn is_constant_or_vacuous(expr: &Expr) -> bool {
    let inner = unwrap_expr_wrappers(expr);
    if contains_disallowed_subexpr(inner)
        || eval_const_bool(inner, 0).is_some()
        || is_literal_only_expr(inner)
    {
        return true;
    }
    let Expr::Binary(bin) = inner else {
        return false;
    };
    if matches!(bin.op, BinOp::And(_)) {
        return has_false_conjunct(inner) || has_single_var_contradiction(inner);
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
                self.names.insert(seg.ident.to_string());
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
            .is_some_and(|seg| kani_any_aliases.contains(&seg.ident.to_string()))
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

fn has_false_conjunct(root: &Expr) -> bool {
    let mut conjuncts = Vec::new();
    collect_conjuncts(root, &mut conjuncts);
    conjuncts
        .into_iter()
        .any(|expr| eval_const_bool(expr, 0) == Some(false))
}

fn has_vacuous_disjunct(root: &Expr) -> bool {
    let mut stack = vec![root];
    while let Some(current) = stack.pop() {
        let inner = unwrap_expr_wrappers(current);
        if eval_const_bool(inner, 0) == Some(true) || has_trivial_self_comparison(inner) {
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

fn has_single_var_contradiction(root: &Expr) -> bool {
    let mut conjuncts = Vec::new();
    collect_conjuncts(root, &mut conjuncts);
    let mut bounds: BTreeMap<String, VarBounds> = BTreeMap::new();
    let mut bool_pos: BTreeSet<String> = BTreeSet::new();
    let mut bool_neg: BTreeSet<String> = BTreeSet::new();

    for expr in conjuncts {
        if record_bool_polarity(expr, &mut bool_pos, &mut bool_neg) {
            return true;
        }
        if let Some(cmp) = normalize_var_int_cmp(expr)
            && apply_int_bound(cmp, &mut bounds)
        {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct VarBounds {
    min_inclusive: Option<i128>,
    max_inclusive: Option<i128>,
    eq_val: Option<i128>,
}

fn record_bool_polarity(
    expr: &Expr,
    pos: &mut BTreeSet<String>,
    neg: &mut BTreeSet<String>,
) -> bool {
    let inner = unwrap_expr_wrappers(expr);
    if let Expr::Unary(un) = inner
        && matches!(un.op, UnOp::Not(_))
        && let Some(name) = simple_var_name(&un.expr)
    {
        neg.insert(name.clone());
        return pos.contains(&name);
    }
    if let Some(name) = simple_var_name(inner) {
        pos.insert(name.clone());
        return neg.contains(&name);
    }
    false
}

fn apply_int_bound(
    (var, op, val): (String, CmpKind, i128),
    bounds: &mut BTreeMap<String, VarBounds>,
) -> bool {
    let slot = bounds.entry(var).or_default();
    match op {
        CmpKind::Eq => {
            if slot.eq_val.is_some_and(|prev| prev != val) {
                return true;
            }
            slot.eq_val = Some(val);
            slot.min_inclusive = Some(slot.min_inclusive.map_or(val, |prev| prev.max(val)));
            slot.max_inclusive = Some(slot.max_inclusive.map_or(val, |prev| prev.min(val)));
        }
        CmpKind::Gt => {
            let bound = val.saturating_add(1);
            slot.min_inclusive = Some(slot.min_inclusive.map_or(bound, |prev| prev.max(bound)));
        }
        CmpKind::Ge => {
            slot.min_inclusive = Some(slot.min_inclusive.map_or(val, |prev| prev.max(val)));
        }
        CmpKind::Lt => {
            let bound = val.saturating_sub(1);
            slot.max_inclusive = Some(slot.max_inclusive.map_or(bound, |prev| prev.min(bound)));
        }
        CmpKind::Le => {
            slot.max_inclusive = Some(slot.max_inclusive.map_or(val, |prev| prev.min(val)));
        }
    }
    matches!((slot.min_inclusive, slot.max_inclusive), (Some(lo), Some(hi)) if lo > hi)
}

#[derive(Clone, Copy)]
enum CmpKind {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
}

fn normalize_var_int_cmp(expr: &Expr) -> Option<(String, CmpKind, i128)> {
    let Expr::Binary(bin) = unwrap_expr_wrappers(expr) else {
        return None;
    };
    let (var, val, flip) = if let (Some(name), Some(num)) =
        (simple_var_name(&bin.left), eval_lit_int(&bin.right, 0))
    {
        (name, num, false)
    } else if let (Some(num), Some(name)) =
        (eval_lit_int(&bin.left, 0), simple_var_name(&bin.right))
    {
        (name, num, true)
    } else {
        return None;
    };
    let kind = match (bin.op, flip) {
        (BinOp::Eq(_), _) => CmpKind::Eq,
        (BinOp::Gt(_), false) | (BinOp::Lt(_), true) => CmpKind::Gt,
        (BinOp::Ge(_), false) | (BinOp::Le(_), true) => CmpKind::Ge,
        (BinOp::Lt(_), false) | (BinOp::Gt(_), true) => CmpKind::Lt,
        (BinOp::Le(_), false) | (BinOp::Ge(_), true) => CmpKind::Le,
        _ => return None,
    };
    Some((var, kind, val))
}

fn simple_var_name(expr: &Expr) -> Option<String> {
    let mut parts = Vec::new();
    let mut cur = unwrap_expr_wrappers(expr);
    while let Expr::Field(field) = cur {
        parts.push(match &field.member {
            syn::Member::Named(ident) => ident.to_string(),
            syn::Member::Unnamed(idx) => idx.index.to_string(),
        });
        cur = unwrap_expr_wrappers(&field.base);
    }
    let Expr::Path(ep) = cur else {
        return None;
    };
    if ep.qself.is_some() || ep.path.leading_colon.is_some() || ep.path.segments.len() != 1 {
        return None;
    }
    let root = ep.path.segments.first()?.ident.to_string();
    if parts.is_empty() {
        return Some(root);
    }
    parts.push(root);
    parts.reverse();
    Some(parts.join("."))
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
    let root = ep.path.segments.first()?.ident.to_string();
    parts.push(root);
    parts.reverse();
    Some(parts.join("."))
}

pub(super) fn member_to_string(member: &syn::Member) -> String {
    match member {
        syn::Member::Named(ident) => ident.to_string(),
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

fn eval_const_bool(root: &Expr, depth: usize) -> Option<bool> {
    if depth >= 32 {
        return None;
    }
    let next = depth.saturating_add(1);
    let inner = unwrap_expr_wrappers(root);
    if let Expr::Lit(expr_lit) = inner
        && let Lit::Bool(bool_lit) = &expr_lit.lit
    {
        return Some(bool_lit.value);
    }
    if let Expr::Unary(un) = inner
        && matches!(un.op, UnOp::Not(_))
    {
        return eval_const_bool(&un.expr, next).map(|val| !val);
    }
    let Expr::Binary(bin) = inner else {
        return None;
    };
    if matches!(bin.op, BinOp::And(_)) {
        return Some(eval_const_bool(&bin.left, next)? && eval_const_bool(&bin.right, next)?);
    }
    if matches!(bin.op, BinOp::Or(_)) {
        return Some(eval_const_bool(&bin.left, next)? || eval_const_bool(&bin.right, next)?);
    }
    if matches!(
        bin.op,
        BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)
    ) {
        return Some(compare_i128(
            bin.op,
            eval_lit_int(&bin.left, next)?,
            eval_lit_int(&bin.right, next)?,
        ));
    }
    None
}

fn eval_lit_int(expr: &Expr, depth: usize) -> Option<i128> {
    if depth >= 32 {
        return None;
    }
    let next = depth.saturating_add(1);
    let inner = unwrap_expr_wrappers(expr);
    if let Expr::Lit(expr_lit) = inner
        && let Lit::Int(int_lit) = &expr_lit.lit
    {
        return int_lit.base10_parse::<i128>().ok();
    }
    if let Expr::Unary(un) = inner
        && matches!(un.op, UnOp::Neg(_))
    {
        return eval_lit_int(&un.expr, next).and_then(i128::checked_neg);
    }
    let Expr::Binary(bin) = inner else {
        return None;
    };
    let left = eval_lit_int(&bin.left, next)?;
    let right = eval_lit_int(&bin.right, next)?;
    if matches!(bin.op, BinOp::Add(_)) {
        left.checked_add(right)
    } else if matches!(bin.op, BinOp::Sub(_)) {
        left.checked_sub(right)
    } else if matches!(bin.op, BinOp::Mul(_)) {
        left.checked_mul(right)
    } else if matches!(bin.op, BinOp::BitAnd(_)) {
        Some(left & right)
    } else if matches!(bin.op, BinOp::BitOr(_)) {
        Some(left | right)
    } else if matches!(bin.op, BinOp::BitXor(_)) {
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
