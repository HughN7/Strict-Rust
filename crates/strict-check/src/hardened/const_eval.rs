use syn::{Expr, Lit};

use super::path_segments_string;

pub(crate) fn is_const_false_cond(expr: &Expr) -> bool {
    let mut stack = vec![(expr, 0_u8)];
    let mut ctx = BoolEvalCtx {
        vals: Vec::new(),
        ops: Vec::new(),
    };
    while let Some((raw, depth)) = stack.pop() {
        if depth >= 16 {
            return false;
        }
        let inner = unwrap_parens(raw);
        if let Expr::Lit(expr_lit) = inner
            && let Lit::Bool(ref b_lit) = expr_lit.lit
        {
            ctx.vals.push(Some(b_lit.value));
            continue;
        }
        if let Expr::Unary(un) = inner
            && matches!(un.op, syn::UnOp::Not(_))
        {
            ctx.ops.push(BoolOp::Not);
            stack.push((&un.expr, depth.saturating_add(1)));
            continue;
        }
        if let Expr::Binary(bin) = inner {
            push_bool_binary(bin, depth, &mut stack, &mut ctx);
            continue;
        }
        ctx.vals.push(None);
    }
    reduce_bool_ops(ctx) == Some(false)
}

struct BoolEvalCtx {
    vals: Vec<Option<bool>>,
    ops: Vec<BoolOp>,
}

enum BoolOp {
    Not,
    And,
    Or,
}

fn push_bool_binary<'a>(
    bin: &'a syn::ExprBinary,
    depth: u8,
    stack: &mut Vec<(&'a Expr, u8)>,
    ctx: &mut BoolEvalCtx,
) {
    let next = depth.saturating_add(1);
    if matches!(bin.op, syn::BinOp::And(_)) {
        ctx.ops.push(BoolOp::And);
        stack.push((&bin.right, next));
        stack.push((&bin.left, next));
        return;
    }
    if matches!(bin.op, syn::BinOp::Or(_)) {
        ctx.ops.push(BoolOp::Or);
        stack.push((&bin.right, next));
        stack.push((&bin.left, next));
        return;
    }
    let (Some(lv), Some(rv)) = (eval_small_int(&bin.left), eval_small_int(&bin.right)) else {
        ctx.vals.push(None);
        return;
    };
    let cmp_bool = if matches!(bin.op, syn::BinOp::Eq(_)) {
        Some(lv == rv)
    } else if matches!(bin.op, syn::BinOp::Ne(_)) {
        Some(lv != rv)
    } else if matches!(bin.op, syn::BinOp::Lt(_)) {
        Some(lv < rv)
    } else if matches!(bin.op, syn::BinOp::Le(_)) {
        Some(lv <= rv)
    } else if matches!(bin.op, syn::BinOp::Gt(_)) {
        Some(lv > rv)
    } else if matches!(bin.op, syn::BinOp::Ge(_)) {
        Some(lv >= rv)
    } else {
        None
    };
    ctx.vals.push(cmp_bool);
}

fn reduce_bool_ops(mut ctx: BoolEvalCtx) -> Option<bool> {
    while let Some(op) = ctx.ops.pop() {
        let out = eval_bool_op(op, &mut ctx.vals);
        ctx.vals.push(out);
    }
    ctx.vals.pop().flatten()
}

fn eval_bool_op(op: BoolOp, vals: &mut Vec<Option<bool>>) -> Option<bool> {
    match op {
        BoolOp::Not => vals.pop().flatten().map(|val| !val),
        BoolOp::And => match (vals.pop().flatten(), vals.pop().flatten()) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        },
        BoolOp::Or => match (vals.pop().flatten(), vals.pop().flatten()) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
    }
}

pub(crate) fn is_zero_int_expr(expr: &Expr) -> bool {
    eval_small_int(expr) == Some(0)
}

pub(crate) fn is_zero_duration_expr(expr: &Expr) -> bool {
    if let Expr::Path(ep) = expr {
        return path_segments_string(&ep.path).ends_with("Duration::ZERO");
    }
    let Expr::Call(call) = expr else {
        return false;
    };
    let Expr::Path(ep) = call.func.as_ref() else {
        return false;
    };
    let path_str = path_segments_string(&ep.path);
    if path_str.contains("Duration::from_") {
        return call.args.first().is_some_and(is_zero_int_expr);
    }
    if path_str.ends_with("Duration::new") {
        return call.args.len() == 2 && call.args.iter().all(is_zero_int_expr);
    }
    false
}

enum IntFrame<'a> {
    Eval(&'a Expr, u8),
    Apply(IntOp),
}

enum IntOp {
    Add,
    Sub,
    Mul,
    Div,
}

pub(crate) fn eval_small_int(root: &Expr) -> Option<i128> {
    let mut stack = vec![IntFrame::Eval(root, 0)];
    let mut vals: Vec<Option<i128>> = Vec::new();
    while let Some(frame) = stack.pop() {
        match frame {
            IntFrame::Eval(raw, depth) => step_int_eval(raw, depth, &mut stack, &mut vals),
            IntFrame::Apply(op) => apply_int_op(op, &mut vals),
        }
    }
    vals.pop().flatten()
}

fn step_int_eval<'a>(
    raw: &'a Expr,
    depth: u8,
    stack: &mut Vec<IntFrame<'a>>,
    vals: &mut Vec<Option<i128>>,
) {
    if depth >= 16 {
        vals.push(None);
        return;
    }
    let expr = unwrap_parens(raw);
    if let Expr::Lit(expr_lit) = expr
        && let Lit::Int(int_lit) = &expr_lit.lit
    {
        vals.push(int_lit.base10_parse::<i128>().ok());
        return;
    }
    if let Expr::Path(ep) = expr {
        let path_str = path_segments_string(&ep.path);
        let is_zero = matches!(
            path_str.as_str(),
            "usize::MIN" | "u8::MIN" | "u16::MIN" | "u32::MIN" | "u64::MIN" | "u128::MIN"
        );
        vals.push(is_zero.then_some(0));
        return;
    }
    let Expr::Binary(bin) = expr else {
        vals.push(None);
        return;
    };
    let op = if matches!(bin.op, syn::BinOp::Add(_)) {
        IntOp::Add
    } else if matches!(bin.op, syn::BinOp::Sub(_)) {
        IntOp::Sub
    } else if matches!(bin.op, syn::BinOp::Mul(_)) {
        IntOp::Mul
    } else if matches!(bin.op, syn::BinOp::Div(_)) {
        IntOp::Div
    } else {
        vals.push(None);
        return;
    };
    let next = depth.saturating_add(1);
    stack.push(IntFrame::Apply(op));
    stack.push(IntFrame::Eval(&bin.right, next));
    stack.push(IntFrame::Eval(&bin.left, next));
}

fn apply_int_op(op: IntOp, vals: &mut Vec<Option<i128>>) {
    let (Some(rhs), Some(lhs)) = (vals.pop().flatten(), vals.pop().flatten()) else {
        vals.push(None);
        return;
    };
    let res = match op {
        IntOp::Add => lhs.checked_add(rhs),
        IntOp::Sub => lhs.checked_sub(rhs),
        IntOp::Mul => lhs.checked_mul(rhs),
        IntOp::Div => lhs.checked_div(rhs),
    };
    vals.push(res);
}

fn unwrap_parens(mut expr: &Expr) -> &Expr {
    loop {
        if let Expr::Paren(paren) = expr {
            expr = &paren.expr;
        } else if let Expr::Group(group) = expr {
            expr = &group.expr;
        } else {
            return expr;
        }
    }
}
