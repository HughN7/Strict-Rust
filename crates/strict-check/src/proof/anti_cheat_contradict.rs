use std::collections::{BTreeMap, BTreeSet};

use syn::{BinOp, Expr, UnOp};

use super::anti_cheat_eval::{EvalInt, eval_lit_int};
use super::shared::{ident_unraw, unwrap_expr_wrappers};

pub(super) fn has_contradiction(conjuncts: &[&Expr]) -> bool {
    let mut bounds: BTreeMap<String, VarBounds> = BTreeMap::new();
    let mut bool_pos: BTreeSet<String> = BTreeSet::new();
    let mut bool_neg: BTreeSet<String> = BTreeSet::new();
    let mut rels = VarRelations::default();

    for expr in conjuncts {
        if record_bool_polarity(expr, &mut bool_pos, &mut bool_neg) {
            return true;
        }
        if let Some(cmp) = normalize_var_int_cmp(expr)
            && apply_int_bound(cmp, &mut bounds)
        {
            return true;
        }
        if record_var_relation(expr, &mut rels) {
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
    ne_vals: BTreeSet<i128>,
}

#[derive(Default)]
struct VarRelations {
    eq_pairs: BTreeSet<(String, String)>,
    ne_pairs: BTreeSet<(String, String)>,
    lt_pairs: BTreeSet<(String, String)>,
    le_pairs: BTreeSet<(String, String)>,
}

#[derive(Clone, Copy)]
enum CmpKind {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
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
            if slot.eq_val.is_some_and(|prev| prev != val) || slot.ne_vals.contains(&val) {
                return true;
            }
            slot.eq_val = Some(val);
            slot.min_inclusive = Some(slot.min_inclusive.map_or(val, |prev| prev.max(val)));
            slot.max_inclusive = Some(slot.max_inclusive.map_or(val, |prev| prev.min(val)));
        }
        CmpKind::Ne => {
            slot.ne_vals.insert(val);
            if slot.eq_val == Some(val) {
                return true;
            }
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
    match (slot.min_inclusive, slot.max_inclusive) {
        (Some(lo), Some(hi)) => lo > hi || (lo == hi && slot.ne_vals.contains(&lo)),
        _ => false,
    }
}

fn record_var_relation(expr: &Expr, rels: &mut VarRelations) -> bool {
    let (inner, negated) = unwrap_negation(expr);
    let Expr::Binary(bin) = inner else {
        return false;
    };
    let (Some(left), Some(right)) = (simple_var_name(&bin.left), simple_var_name(&bin.right)) else {
        return false;
    };
    let Some(kind) = map_cmp_kind(bin.op, negated, false) else {
        return false;
    };
    let ordered = if left <= right {
        (left.clone(), right.clone())
    } else {
        (right.clone(), left.clone())
    };
    check_and_insert_rel(kind, (left, right), ordered, rels)
}

fn check_and_insert_rel(
    kind: CmpKind,
    (left, right): (String, String),
    ordered: (String, String),
    rels: &mut VarRelations,
) -> bool {
    match kind {
        CmpKind::Eq => {
            rels.eq_pairs.insert(ordered.clone());
            rels.ne_pairs.contains(&ordered)
                || rels.lt_pairs.contains(&(left.clone(), right.clone()))
                || rels.lt_pairs.contains(&(right, left))
        }
        CmpKind::Ne => {
            rels.ne_pairs.insert(ordered.clone());
            rels.eq_pairs.contains(&ordered)
        }
        CmpKind::Lt => {
            rels.lt_pairs.insert((left.clone(), right.clone()));
            rels.eq_pairs.contains(&ordered)
                || rels.lt_pairs.contains(&(right.clone(), left.clone()))
                || rels.le_pairs.contains(&(right, left))
        }
        CmpKind::Le => {
            rels.le_pairs.insert((left.clone(), right.clone()));
            rels.lt_pairs.contains(&(right, left))
        }
        CmpKind::Gt => {
            rels.lt_pairs.insert((right.clone(), left.clone()));
            rels.eq_pairs.contains(&ordered)
                || rels.lt_pairs.contains(&(left.clone(), right.clone()))
                || rels.le_pairs.contains(&(left, right))
        }
        CmpKind::Ge => {
            rels.le_pairs.insert((right.clone(), left.clone()));
            rels.lt_pairs.contains(&(left, right))
        }
    }
}

fn normalize_var_int_cmp(expr: &Expr) -> Option<(String, CmpKind, i128)> {
    let (inner, negated) = unwrap_negation(expr);
    let Expr::Binary(bin) = inner else {
        return None;
    };
    let (var, val, flip) = match (simple_var_name(&bin.left), eval_lit_int(&bin.right, 0)) {
        (Some(name), EvalInt::Known(num)) => (name, num, false),
        _ => match (eval_lit_int(&bin.left, 0), simple_var_name(&bin.right)) {
            (EvalInt::Known(num), Some(name)) => (name, num, true),
            _ => return None,
        },
    };
    let kind = map_cmp_kind(bin.op, negated, flip)?;
    Some((var, kind, val))
}

fn unwrap_negation(mut expr: &Expr) -> (&Expr, bool) {
    let mut neg = false;
    loop {
        let inner = unwrap_expr_wrappers(expr);
        if let Expr::Unary(un) = inner
            && matches!(un.op, UnOp::Not(_))
        {
            neg = !neg;
            expr = &un.expr;
        } else {
            return (inner, neg);
        }
    }
}

fn map_cmp_kind(op: BinOp, negated: bool, flip: bool) -> Option<CmpKind> {
    let base = match (op, flip) {
        (BinOp::Eq(_), _) => CmpKind::Eq,
        (BinOp::Ne(_), _) => CmpKind::Ne,
        (BinOp::Gt(_), false) | (BinOp::Lt(_), true) => CmpKind::Gt,
        (BinOp::Ge(_), false) | (BinOp::Le(_), true) => CmpKind::Ge,
        (BinOp::Lt(_), false) | (BinOp::Gt(_), true) => CmpKind::Lt,
        (BinOp::Le(_), false) | (BinOp::Ge(_), true) => CmpKind::Le,
        _ => return None,
    };
    Some(if negated { negate_cmp_kind(base) } else { base })
}

fn negate_cmp_kind(kind: CmpKind) -> CmpKind {
    match kind {
        CmpKind::Eq => CmpKind::Ne,
        CmpKind::Ne => CmpKind::Eq,
        CmpKind::Gt => CmpKind::Le,
        CmpKind::Ge => CmpKind::Lt,
        CmpKind::Lt => CmpKind::Ge,
        CmpKind::Le => CmpKind::Gt,
    }
}

fn simple_var_name(expr: &Expr) -> Option<String> {
    let mut parts = Vec::new();
    let mut cur = unwrap_cast_and_wrappers(expr);
    while let Expr::Field(field) = cur {
        parts.push(match &field.member {
            syn::Member::Named(ident) => ident_unraw(ident),
            syn::Member::Unnamed(idx) => idx.index.to_string(),
        });
        cur = unwrap_cast_and_wrappers(&field.base);
    }
    let Expr::Path(ep) = cur else {
        return None;
    };
    if ep.qself.is_some() || ep.path.leading_colon.is_some() || ep.path.segments.len() != 1 {
        return None;
    }
    let root = ident_unraw(&ep.path.segments.first()?.ident);
    if parts.is_empty() {
        return Some(root);
    }
    parts.push(root);
    parts.reverse();
    Some(parts.join("."))
}

fn unwrap_cast_and_wrappers(mut expr: &Expr) -> &Expr {
    loop {
        let inner = unwrap_expr_wrappers(expr);
        if let Expr::Cast(cast) = inner {
            expr = &cast.expr;
        } else {
            return inner;
        }
    }
}
