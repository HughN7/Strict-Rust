use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{BinOp, Expr};

use super::anti_cheat_assume::collect_pat_idents;
use super::anti_cheat_eval::collect_expr_idents;
use super::anti_cheat_helpers::{HelperParamSpec, HelperTable};
use super::shared::{ident_unraw, syn_path_normalized};

#[derive(Clone)]
pub(super) struct ForwardedCall {
    pub callee_name: String,
    pub is_method_syntax: bool,
    pub arg_param_indices: Vec<BTreeSet<usize>>,
}

#[derive(Clone)]
pub(super) struct PendingHelper {
    pub name: String,
    pub is_pub: bool,
    pub is_trait_method: bool,
    pub has_receiver: bool,
    pub forwarded_calls: Vec<ForwardedCall>,
}

pub(super) fn analyze_helper_body(
    param_sets: &[BTreeSet<String>],
    block: &syn::Block,
) -> (BTreeSet<usize>, Vec<ForwardedCall>) {
    let mut param_taint = seed_param_taint(param_sets);
    propagate_local_taint(block, &mut param_taint);
    collect_assumes_and_calls(block, &param_taint)
}

pub(super) fn propagate_wrappers(pending: &[PendingHelper], helpers: &mut HelperTable) {
    while propagate_wrappers_pass(pending, helpers) {}
}

fn propagate_wrappers_pass(pending: &[PendingHelper], helpers: &mut HelperTable) -> bool {
    let mut changed = false;
    for wrapper in pending {
        let implied = collect_implied_param_indices(wrapper, helpers);
        if !implied.is_empty() {
            changed |= merge_wrapper_entry(wrapper, implied, helpers);
        }
    }
    changed
}

fn seed_param_taint(param_sets: &[BTreeSet<String>]) -> BTreeMap<String, BTreeSet<usize>> {
    let mut taint: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for (idx, idents) in param_sets.iter().enumerate() {
        for name in idents {
            taint.entry(name.clone()).or_default().insert(idx);
        }
    }
    taint
}

fn propagate_local_taint(
    block: &syn::Block,
    param_taint: &mut BTreeMap<String, BTreeSet<usize>>,
) {
    let mut collector = AssignEdgeCollector::default();
    collector.visit_block(block);
    let mut changed = true;
    while changed {
        changed = false;
        for (lhs_names, rhs_idents) in &collector.edges {
            let rhs_hits = gather_ident_taint(rhs_idents, param_taint);
            changed |= insert_taint_into_targets(lhs_names, &rhs_hits, param_taint);
        }
    }
}

fn collect_assumes_and_calls(
    block: &syn::Block,
    param_taint: &BTreeMap<String, BTreeSet<usize>>,
) -> (BTreeSet<usize>, Vec<ForwardedCall>) {
    let mut collector = CallCollector {
        param_taint,
        direct_assumed: BTreeSet::new(),
        forwarded_calls: Vec::new(),
    };
    collector.visit_block(block);
    (collector.direct_assumed, collector.forwarded_calls)
}

fn collect_implied_param_indices(
    wrapper: &PendingHelper,
    helpers: &HelperTable,
) -> BTreeSet<usize> {
    let mut implied = BTreeSet::new();
    for fc in &wrapper.forwarded_calls {
        for callee in helpers.candidate_names(&fc.callee_name, fc.is_method_syntax) {
            let Some(spec) = helpers.entries.get(&callee) else {
                continue;
            };
            extend_implied_from_spec(fc, spec, &mut implied);
        }
    }
    implied
}

fn extend_implied_from_spec(
    fc: &ForwardedCall,
    spec: &HelperParamSpec,
    implied: &mut BTreeSet<usize>,
) {
    let shift = usize::from(fc.is_method_syntax && !spec.has_receiver);
    for &callee_idx in &spec.assumed_indices {
        let Some(adj_idx) = callee_idx.checked_add(shift) else {
            continue;
        };
        let Some(arg_taint) = fc.arg_param_indices.get(adj_idx) else {
            continue;
        };
        implied.extend(arg_taint.iter().copied());
    }
}

fn merge_wrapper_entry(
    wrapper: &PendingHelper,
    implied: BTreeSet<usize>,
    helpers: &mut HelperTable,
) -> bool {
    if let Some(entry) = helpers.entries.get_mut(&wrapper.name) {
        let before = entry.assumed_indices.len();
        entry.assumed_indices.extend(implied);
        entry.is_pub |= wrapper.is_pub;
        return entry.assumed_indices.len() > before;
    }
    helpers.entries.insert(
        wrapper.name.clone(),
        HelperParamSpec {
            is_pub: wrapper.is_pub,
            is_trait_method: wrapper.is_trait_method,
            has_receiver: wrapper.has_receiver,
            assumed_indices: implied,
        },
    );
    true
}

fn gather_ident_taint(
    idents: &BTreeSet<String>,
    param_taint: &BTreeMap<String, BTreeSet<usize>>,
) -> BTreeSet<usize> {
    let mut hits = BTreeSet::new();
    for ident in idents {
        let root = ident.split('.').next().unwrap_or(ident.as_str());
        if let Some(set) = param_taint.get(ident) {
            hits.extend(set.iter().copied());
        }
        if let Some(set) = param_taint.get(root) {
            hits.extend(set.iter().copied());
        }
    }
    hits
}

fn insert_taint_into_targets(
    lhs_names: &BTreeSet<String>,
    rhs_hits: &BTreeSet<usize>,
    param_taint: &mut BTreeMap<String, BTreeSet<usize>>,
) -> bool {
    if rhs_hits.is_empty() {
        return false;
    }
    let mut changed = false;
    for target in lhs_names {
        let root = target.split('.').next().unwrap_or(target.as_str());
        let entry = param_taint.entry(target.clone()).or_default();
        let before = entry.len();
        entry.extend(rhs_hits.iter().copied());
        changed |= entry.len() > before;
        if root != target.as_str() {
            let root_entry = param_taint.entry(root.to_owned()).or_default();
            let root_before = root_entry.len();
            root_entry.extend(rhs_hits.iter().copied());
            changed |= root_entry.len() > root_before;
        }
    }
    changed
}

#[derive(Default)]
struct AssignEdgeCollector {
    edges: Vec<(BTreeSet<String>, BTreeSet<String>)>,
}

impl<'ast> Visit<'ast> for AssignEdgeCollector {
    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init {
            let lhs: BTreeSet<String> = collect_pat_idents(&node.pat).into_iter().collect();
            let rhs = collect_expr_idents(&init.expr);
            if !lhs.is_empty() && !rhs.is_empty() {
                self.edges.push((lhs, rhs));
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        let lhs = collect_expr_idents(&node.left);
        let rhs = collect_expr_idents(&node.right);
        if !lhs.is_empty() && !rhs.is_empty() {
            self.edges.push((lhs, rhs));
        }
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if is_assign_binop(&node.op) {
            let lhs = collect_expr_idents(&node.left);
            let rhs = collect_expr_idents(&node.right);
            if !lhs.is_empty() && !rhs.is_empty() {
                self.edges.push((lhs, rhs));
            }
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        let lhs: BTreeSet<String> = collect_pat_idents(&node.pat).into_iter().collect();
        let rhs = collect_expr_idents(&node.expr);
        if !lhs.is_empty() && !rhs.is_empty() {
            self.edges.push((lhs, rhs));
        }
        visit::visit_expr_let(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        let rhs = collect_expr_idents(&node.expr);
        if rhs.is_empty() {
            visit::visit_expr_match(self, node);
            return;
        }
        for arm in &node.arms {
            let lhs: BTreeSet<String> = collect_pat_idents(&arm.pat).into_iter().collect();
            if !lhs.is_empty() {
                self.edges.push((lhs, rhs.clone()));
            }
        }
        visit::visit_expr_match(self, node);
    }
}

fn is_assign_binop(op: &BinOp) -> bool {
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

struct CallCollector<'a> {
    param_taint: &'a BTreeMap<String, BTreeSet<usize>>,
    direct_assumed: BTreeSet<usize>,
    forwarded_calls: Vec<ForwardedCall>,
}

impl<'ast> Visit<'ast> for CallCollector<'_> {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let mut func: &Expr = &node.func;
        while let Expr::Paren(paren) = func {
            func = &paren.expr;
        }
        if let Expr::Path(ep) = func {
            if syn_path_normalized(&ep.path) == "kani::assume" {
                let idents: BTreeSet<String> =
                    node.args.iter().flat_map(collect_expr_idents).collect();
                self.direct_assumed
                    .extend(gather_ident_taint(&idents, self.param_taint));
            } else if let Some(seg) = ep.path.segments.last() {
                let arg_param_indices = node
                    .args
                    .iter()
                    .map(|arg| gather_ident_taint(&collect_expr_idents(arg), self.param_taint))
                    .collect();
                self.forwarded_calls.push(ForwardedCall {
                    callee_name: ident_unraw(&seg.ident),
                    is_method_syntax: false,
                    arg_param_indices,
                });
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let arg_param_indices = std::iter::once(&*node.receiver)
            .chain(node.args.iter())
            .map(|arg| gather_ident_taint(&collect_expr_idents(arg), self.param_taint))
            .collect();
        self.forwarded_calls.push(ForwardedCall {
            callee_name: ident_unraw(&node.method),
            is_method_syntax: true,
            arg_param_indices,
        });
        visit::visit_expr_method_call(self, node);
    }
}
