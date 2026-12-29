use std::collections::{BTreeMap, BTreeSet, VecDeque};

use syn::{BinOp, Expr, UnOp};

use super::anti_cheat_eval::{EvalInt, eval_lit_int};
use super::shared::{ident_unraw, unwrap_expr_wrappers};

#[derive(Debug, Clone, Default)]
pub(super) struct AssumeConstraintState {
    bounds: BTreeMap<String, VarBounds>,
    bool_pos: BTreeSet<String>,
    bool_neg: BTreeSet<String>,
    rels: VarRelations,
}

impl AssumeConstraintState {
    pub(super) fn apply_and_check(&mut self, conjuncts: &[&Expr]) -> bool {
        for expr in conjuncts {
            if record_bool_polarity(expr, &mut self.bool_pos, &mut self.bool_neg) {
                return true;
            }
            if let Some(cmp) = normalize_var_int_cmp(expr)
                && apply_int_bound(cmp, &mut self.bounds)
            {
                return true;
            }
            if record_var_relation(expr, &mut self.rels) {
                return true;
            }
        }
        has_rel_contradiction(&self.rels)
    }

    pub(super) fn clear_var(&mut self, name: &str) {
        let prefix = format!("{name}.");
        let matches_var = |key: &String| key == name || key.starts_with(&prefix);
        self.bounds.retain(|key, _| !matches_var(key));
        self.bool_pos.retain(|key| !matches_var(key));
        self.bool_neg.retain(|key| !matches_var(key));
        self.rels
            .eq_pairs
            .retain(|(lhs, rhs)| !matches_var(lhs) && !matches_var(rhs));
        self.rels
            .ne_pairs
            .retain(|(lhs, rhs)| !matches_var(lhs) && !matches_var(rhs));
        self.rels
            .lt_pairs
            .retain(|(lhs, rhs)| !matches_var(lhs) && !matches_var(rhs));
        self.rels
            .le_pairs
            .retain(|(lhs, rhs)| !matches_var(lhs) && !matches_var(rhs));
    }
}

pub(super) fn has_contradiction(conjuncts: &[&Expr]) -> bool {
    let mut state = AssumeConstraintState::default();
    state.apply_and_check(conjuncts)
}

fn has_rel_contradiction(rels: &VarRelations) -> bool {
    let mut ord_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut eq_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (lhs, rhs) in &rels.lt_pairs {
        ord_adj.entry(lhs.as_str()).or_default().push(rhs.as_str());
    }
    for (lhs, rhs) in &rels.le_pairs {
        ord_adj.entry(lhs.as_str()).or_default().push(rhs.as_str());
    }
    for (lhs, rhs) in &rels.eq_pairs {
        ord_adj.entry(lhs.as_str()).or_default().push(rhs.as_str());
        ord_adj.entry(rhs.as_str()).or_default().push(lhs.as_str());
        eq_adj.entry(lhs.as_str()).or_default().push(rhs.as_str());
        eq_adj.entry(rhs.as_str()).or_default().push(lhs.as_str());
    }
    for (lhs, rhs) in &rels.lt_pairs {
        if bfs_reaches(&ord_adj, rhs.as_str(), lhs.as_str()) {
            return true;
        }
    }
    for (lhs, rhs) in &rels.ne_pairs {
        if bfs_reaches(&eq_adj, lhs.as_str(), rhs.as_str()) {
            return true;
        }
    }
    false
}

struct BfsState<'a> {
    seen: BTreeSet<&'a str>,
    queue: VecDeque<&'a str>,
}

fn bfs_reaches<'a>(adj: &BTreeMap<&str, Vec<&'a str>>, start: &'a str, target: &str) -> bool {
    if start == target {
        return true;
    }
    let mut state = BfsState {
        seen: BTreeSet::new(),
        queue: VecDeque::new(),
    };
    state.seen.insert(start);
    state.queue.push_back(start);
    while let Some(cur) = state.queue.pop_front() {
        if enqueue_neighbors(adj, cur, target, &mut state) {
            return true;
        }
    }
    false
}

fn enqueue_neighbors<'a>(
    adj: &BTreeMap<&str, Vec<&'a str>>,
    cur: &str,
    target: &str,
    state: &mut BfsState<'a>,
) -> bool {
    let Some(nexts) = adj.get(cur) else {
        return false;
    };
    for &next in nexts {
        if next == target {
            return true;
        }
        if state.seen.insert(next) {
            state.queue.push_back(next);
        }
    }
    false
}

#[derive(Debug, Clone, Default)]
struct VarBounds {
    min_inclusive: Option<i128>,
    max_inclusive: Option<i128>,
    eq_val: Option<i128>,
    ne_vals: BTreeSet<i128>,
}

#[derive(Debug, Clone, Default)]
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
    let (next_min, next_max) = update_interval_bounds(slot.min_inclusive, slot.max_inclusive, op, val);
    slot.min_inclusive = next_min;
    slot.max_inclusive = next_max;
    match op {
        CmpKind::Eq => {
            if slot.eq_val.is_some_and(|prev| prev != val) || slot.ne_vals.contains(&val) {
                return true;
            }
            slot.eq_val = Some(val);
        }
        CmpKind::Ne => {
            slot.ne_vals.insert(val);
            if slot.eq_val == Some(val) {
                return true;
            }
        }
        CmpKind::Gt | CmpKind::Ge | CmpKind::Lt | CmpKind::Le => {}
    }
    match (slot.min_inclusive, slot.max_inclusive) {
        (Some(lo), Some(hi)) => lo > hi || (lo == hi && slot.ne_vals.contains(&lo)),
        _ => false,
    }
}

fn update_interval_bounds(
    min_inclusive: Option<i128>,
    max_inclusive: Option<i128>,
    op: CmpKind,
    val: i128,
) -> (Option<i128>, Option<i128>) {
    match op {
        CmpKind::Eq => (
            Some(min_inclusive.map_or(val, |prev| prev.max(val))),
            Some(max_inclusive.map_or(val, |prev| prev.min(val))),
        ),
        CmpKind::Ne => (min_inclusive, max_inclusive),
        CmpKind::Gt => {
            let bound = val.saturating_add(1);
            (
                Some(min_inclusive.map_or(bound, |prev| prev.max(bound))),
                max_inclusive,
            )
        }
        CmpKind::Ge => (
            Some(min_inclusive.map_or(val, |prev| prev.max(val))),
            max_inclusive,
        ),
        CmpKind::Lt => {
            let bound = val.saturating_sub(1);
            (
                min_inclusive,
                Some(max_inclusive.map_or(bound, |prev| prev.min(bound))),
            )
        }
        CmpKind::Le => (
            min_inclusive,
            Some(max_inclusive.map_or(val, |prev| prev.min(val))),
        ),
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

#[cfg(kani)]
mod kani_proofs {
    use super::{CmpKind, update_interval_bounds};

    #[kani::proof]
    fn prove_interval_bound_soundness() {
        let tag1: u8 = kani::any();
        let tag2: u8 = kani::any();
        kani::assume(tag1 < 6 && tag2 < 6);
        let op1 = symbolic_cmp(tag1);
        let op2 = symbolic_cmp(tag2);
        let val1 = i128::from(kani::any::<i64>());
        let val2 = i128::from(kani::any::<i64>());
        let x: i128 = kani::any();
        let (lo1, hi1) = update_interval_bounds(None, None, op1, val1);
        let (lo2, hi2) = update_interval_bounds(lo1, hi1, op2, val2);
        if eval_cmp(x, op1, val1) && eval_cmp(x, op2, val2) {
            assert!(lo2.is_none_or(|lo| x >= lo));
            assert!(hi2.is_none_or(|hi| x <= hi));
        }
    }

    fn symbolic_cmp(tag: u8) -> CmpKind {
        match tag {
            0 => CmpKind::Eq,
            1 => CmpKind::Ne,
            2 => CmpKind::Gt,
            3 => CmpKind::Ge,
            4 => CmpKind::Lt,
            _ => CmpKind::Le,
        }
    }

    fn eval_cmp(x: i128, op: CmpKind, val: i128) -> bool {
        match op {
            CmpKind::Eq => x == val,
            CmpKind::Ne => x != val,
            CmpKind::Gt => x > val,
            CmpKind::Ge => x >= val,
            CmpKind::Lt => x < val,
            CmpKind::Le => x <= val,
        }
    }
}
