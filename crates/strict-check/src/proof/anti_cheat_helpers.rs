use std::collections::{BTreeMap, BTreeSet, VecDeque};

use proc_macro2::Span;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Expr, FnArg, Token, UseTree, Visibility};

use crate::output::Finding;

use super::anti_cheat_assume::collect_pat_idents;
use super::anti_cheat_eval::{collect_expr_idents, expr_contains_call};
use super::shared::{emit_cheat, ident_unraw, syn_path_normalized};

#[derive(Default)]
pub(super) struct HelperParamSpec {
    pub is_pub: bool,
    pub is_trait_method: bool,
    pub has_receiver: bool,
    pub assumed_indices: BTreeSet<usize>,
}

pub(super) struct HelperTable {
    pub entries: BTreeMap<String, HelperParamSpec>,
    pub proof_roots: BTreeSet<String>,
    pub call_edges: BTreeMap<String, BTreeSet<String>>,
}

pub(super) struct HelperFnInput<'a> {
    pub name: String,
    pub vis: &'a Visibility,
    pub inputs: &'a Punctuated<FnArg, Token![,]>,
    pub block: &'a syn::Block,
    pub is_trait_method: bool,
    pub rel_file: &'a str,
    pub span: Span,
}

pub(super) struct CallCheckInput<'a> {
    pub rel_file: &'a str,
    pub caller_name: &'a str,
    pub symbolic_vars: &'a BTreeSet<String>,
}

impl HelperTable {
    pub(super) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            proof_roots: BTreeSet::new(),
            call_edges: BTreeMap::new(),
        }
    }

    pub(super) fn record_proof_root(&mut self, name: String) {
        self.proof_roots.insert(name);
    }

    pub(super) fn is_registered(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    pub(super) fn register_fn(&mut self, input: HelperFnInput<'_>, findings: &mut Vec<Finding>) {
        let has_receiver = matches!(input.inputs.first(), Some(FnArg::Receiver(_)));
        let param_sets = extract_param_ident_sets(input.inputs);
        let assumed_indices = find_assumed_param_indices(&param_sets, input.block);
        if assumed_indices.is_empty() {
            return;
        }
        if self.entries.contains_key(&input.name) {
            emit_cheat(
                findings,
                input.rel_file,
                input.span,
                format!(
                    "duplicate or shadowed `#[cfg(kani)]` helper `{}` applying `kani::assume` to parameters is forbidden",
                    input.name
                ),
            );
            return;
        }
        let is_pub = matches!(input.vis, Visibility::Public(_) | Visibility::Restricted(_));
        self.entries.insert(
            input.name,
            HelperParamSpec {
                is_pub,
                is_trait_method: input.is_trait_method,
                has_receiver,
                assumed_indices,
            },
        );
    }

    pub(super) fn record_call(
        &mut self,
        ctx: &CallCheckInput<'_>,
        call: &syn::ExprCall,
        findings: &mut Vec<Finding>,
    ) {
        let mut func: &Expr = &call.func;
        while let Expr::Paren(paren) = func {
            func = &paren.expr;
        }
        let Expr::Path(ep) = func else {
            return;
        };
        let Some(seg) = ep.path.segments.last() else {
            return;
        };
        let fn_name = ident_unraw(&seg.ident);
        let collected: Vec<&Expr> = call.args.iter().collect();
        let req = SpecCheckReq {
            ctx,
            fn_name: &fn_name,
            span: seg.ident.span(),
            args: &collected,
            is_method_syntax: false,
        };
        self.check_args_against_spec(&req, findings);
    }

    pub(super) fn record_method_call(
        &mut self,
        ctx: &CallCheckInput<'_>,
        mcall: &syn::ExprMethodCall,
        findings: &mut Vec<Finding>,
    ) {
        let fn_name = ident_unraw(&mcall.method);
        let collected: Vec<&Expr> = std::iter::once(&*mcall.receiver)
            .chain(mcall.args.iter())
            .collect();
        let req = SpecCheckReq {
            ctx,
            fn_name: &fn_name,
            span: mcall.method.span(),
            args: &collected,
            is_method_syntax: true,
        };
        self.check_args_against_spec(&req, findings);
    }

    fn check_args_against_spec(&mut self, req: &SpecCheckReq<'_>, findings: &mut Vec<Finding>) {
        let Some(spec) = self.entries.get(req.fn_name) else {
            return;
        };
        self.call_edges
            .entry(req.ctx.caller_name.to_owned())
            .or_default()
            .insert(req.fn_name.to_owned());
        let shift = usize::from(req.is_method_syntax && !spec.has_receiver);
        for &idx in &spec.assumed_indices {
            let Some(adj_idx) = idx.checked_add(shift) else {
                continue;
            };
            let Some(arg) = req.args.get(adj_idx) else {
                continue;
            };
            check_single_helper_arg(req, arg, findings);
        }
    }

    pub(super) fn finalize(&self, rel_file: &str, findings: &mut Vec<Finding>) {
        let reachable = compute_reachable_helpers(&self.proof_roots, &self.call_edges);
        for (name, spec) in &self.entries {
            if spec.is_pub {
                emit_cheat(
                    findings,
                    rel_file,
                    Span::call_site(),
                    format!(
                        "public `#[cfg(kani)]` helper `{name}` applies `kani::assume` to caller-supplied parameter"
                    ),
                );
            } else if !spec.is_trait_method && !reachable.contains(name) {
                emit_cheat(
                    findings,
                    rel_file,
                    Span::call_site(),
                    format!(
                        "uncalled `#[cfg(kani)]` helper `{name}` applies `kani::assume` to unconstrained parameter"
                    ),
                );
            }
        }
    }
}

struct SpecCheckReq<'a> {
    ctx: &'a CallCheckInput<'a>,
    fn_name: &'a str,
    span: Span,
    args: &'a [&'a Expr],
    is_method_syntax: bool,
}

fn check_single_helper_arg(req: &SpecCheckReq<'_>, arg: &Expr, findings: &mut Vec<Finding>) {
    if expr_contains_call(arg) {
        emit_cheat(
            findings,
            req.ctx.rel_file,
            req.span,
            format!(
                "call to `#[cfg(kani)]` helper `{}` passes call expression to parameter used in `kani::assume`",
                req.fn_name
            ),
        );
        return;
    }
    if !is_direct_symbolic_arg(arg, req.ctx.symbolic_vars) {
        emit_cheat(
            findings,
            req.ctx.rel_file,
            req.span,
            format!(
                "call to `#[cfg(kani)]` helper `{}` passes non-symbolic or composite argument to parameter used in `kani::assume`",
                req.fn_name
            ),
        );
    }
}

fn is_direct_symbolic_arg(arg: &Expr, symbolic_vars: &BTreeSet<String>) -> bool {
    let mut inner = arg;
    loop {
        if let Expr::Paren(paren) = inner {
            inner = &paren.expr;
        } else if let Expr::Group(group) = inner {
            inner = &group.expr;
        } else if let Expr::Reference(ref_expr) = inner
            && ref_expr.mutability.is_none()
        {
            inner = &ref_expr.expr;
        } else {
            break;
        }
    }
    if let Expr::Path(ep) = inner {
        return ep.qself.is_none()
            && ep.path.leading_colon.is_none()
            && ep.path.segments.len() == 1
            && ep
                .path
                .segments
                .first()
                .is_some_and(|seg| symbolic_vars.contains(&ident_unraw(&seg.ident)));
    }
    if let Expr::Field(field_expr) = inner {
        return super::anti_cheat_eval::collect_expr_field_chain(field_expr)
            .is_some_and(|chain| symbolic_vars.contains(&chain));
    }
    false
}

fn compute_reachable_helpers(
    roots: &BTreeSet<String>,
    edges: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for root in roots {
        if visited.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    while let Some(curr) = queue.pop_front() {
        let Some(targets) = edges.get(&curr) else {
            continue;
        };
        queue.extend(
            targets
                .iter()
                .filter(|target| visited.insert((*target).clone()))
                .cloned(),
        );
    }
    visited
}

fn extract_param_ident_sets(inputs: &Punctuated<FnArg, Token![,]>) -> Vec<BTreeSet<String>> {
    inputs
        .iter()
        .map(|arg| match arg {
            FnArg::Typed(pat_type) => collect_pat_idents(&pat_type.pat).into_iter().collect(),
            FnArg::Receiver(_) => BTreeSet::from([String::from("self")]),
        })
        .collect()
}

fn find_assumed_param_indices(
    param_sets: &[BTreeSet<String>],
    block: &syn::Block,
) -> BTreeSet<usize> {
    struct AssumeParamFinder<'a> {
        param_sets: &'a [BTreeSet<String>],
        indices: BTreeSet<usize>,
    }

    impl<'ast> Visit<'ast> for AssumeParamFinder<'_> {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            record_assume_param_hits(self.param_sets, node, &mut self.indices);
            visit::visit_expr_call(self, node);
        }
    }

    let mut finder = AssumeParamFinder {
        param_sets,
        indices: BTreeSet::new(),
    };
    finder.visit_block(block);
    finder.indices
}

fn record_assume_param_hits(
    param_sets: &[BTreeSet<String>],
    node: &syn::ExprCall,
    indices: &mut BTreeSet<usize>,
) {
    let Expr::Path(ep) = &*node.func else {
        return;
    };
    if syn_path_normalized(&ep.path) != "kani::assume" {
        return;
    }
    for ident in node.args.iter().flat_map(collect_expr_idents) {
        let root = ident.split('.').next().unwrap_or(ident.as_str());
        let hits = param_sets
            .iter()
            .enumerate()
            .filter(|(_, pset)| pset.contains(&ident) || pset.contains(root))
            .map(|(pos, _)| pos);
        indices.extend(hits);
    }
}

pub(super) fn check_forbidden_use_admit_assume(
    rel_file: &str,
    root_tree: &UseTree,
    findings: &mut Vec<Finding>,
) {
    let mut stack = vec![root_tree];
    while let Some(tree) = stack.pop() {
        step_use_admit_assume(rel_file, tree, &mut stack, findings);
    }
}

fn step_use_admit_assume<'a>(
    rel_file: &str,
    tree: &'a UseTree,
    stack: &mut Vec<&'a UseTree>,
    findings: &mut Vec<Finding>,
) {
    match tree {
        UseTree::Path(path_node) => stack.push(&path_node.tree),
        UseTree::Group(group) => stack.extend(group.items.iter()),
        UseTree::Name(name_node) => {
            let name = ident_unraw(&name_node.ident);
            if matches!(name.as_str(), "admit" | "assume" | "include") {
                emit_cheat(
                    findings,
                    rel_file,
                    name_node.ident.span(),
                    format!("importing `{name}` via `use` is forbidden"),
                );
            }
        }
        UseTree::Rename(rename_node) => {
            let name = ident_unraw(&rename_node.ident);
            if matches!(name.as_str(), "admit" | "assume" | "include") {
                emit_cheat(
                    findings,
                    rel_file,
                    rename_node.ident.span(),
                    format!("aliasing `{name}` via `use ... as ...` is forbidden"),
                );
            }
        }
        UseTree::Glob(_) => {}
    }
}

pub(super) fn is_admit_or_assume_path(ep: &syn::ExprPath) -> Option<String> {
    let last = ident_unraw(&ep.path.segments.last()?.ident);
    if last == "admit" || last == "assume" {
        Some(syn_path_normalized(&ep.path))
    } else {
        None
    }
}
