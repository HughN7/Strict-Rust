use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::Span;
use syn::visit::{self, Visit};
use syn::{Expr, FnArg, Token, UseTree, Visibility};
use syn::punctuated::Punctuated;

use crate::output::Finding;

use super::anti_cheat_assume::collect_pat_idents;
use super::anti_cheat_eval::collect_expr_idents;
use super::shared::{emit_cheat, syn_path_normalized};

#[derive(Default)]
pub(super) struct HelperParamSpec {
    pub is_pub: bool,
    pub is_trait_method: bool,
    pub assumed_indices: BTreeSet<usize>,
    pub called: bool,
}

pub(super) struct HelperTable {
    pub entries: BTreeMap<String, HelperParamSpec>,
}

pub(super) struct HelperFnInput<'a> {
    pub name: String,
    pub vis: &'a Visibility,
    pub inputs: &'a Punctuated<FnArg, Token![,]>,
    pub block: &'a syn::Block,
    pub is_trait_method: bool,
}

impl HelperTable {
    pub(super) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub(super) fn register_fn(&mut self, input: HelperFnInput<'_>) {
        let param_names = extract_param_names(input.inputs);
        let assumed_indices = find_assumed_param_indices(&param_names, input.block);
        if assumed_indices.is_empty() {
            return;
        }
        let is_pub = matches!(input.vis, Visibility::Public(_) | Visibility::Restricted(_));
        self.entries.insert(
            input.name,
            HelperParamSpec {
                is_pub,
                is_trait_method: input.is_trait_method,
                assumed_indices,
                called: false,
            },
        );
    }

    pub(super) fn record_call(
        &mut self,
        rel_file: &str,
        call: &syn::ExprCall,
        symbolic_vars: &BTreeSet<String>,
        findings: &mut Vec<Finding>,
    ) {
        let Expr::Path(ep) = &*call.func else {
            return;
        };
        if ep.qself.is_some() || ep.path.leading_colon.is_some() || ep.path.segments.len() != 1 {
            return;
        }
        let Some(seg) = ep.path.segments.first() else {
            return;
        };
        let fn_name = seg.ident.to_string();
        let Some(spec) = self.entries.get_mut(&fn_name) else {
            return;
        };
        spec.called = true;
        for &idx in &spec.assumed_indices {
            let Some(arg) = call.args.iter().nth(idx) else {
                continue;
            };
            let refs = collect_expr_idents(arg);
            let is_symbolic = !refs.is_empty() && refs.iter().all(|name| symbolic_vars.contains(name));
            if !is_symbolic {
                emit_cheat(
                    findings,
                    rel_file,
                    seg.ident.span(),
                    format!(
                        "call to `#[cfg(kani)]` helper `{fn_name}` passes non-symbolic argument to parameter used in `kani::assume`"
                    ),
                );
            }
        }
    }

    pub(super) fn finalize(&self, rel_file: &str, findings: &mut Vec<Finding>) {
        for (name, spec) in &self.entries {
            if spec.is_trait_method {
                continue;
            }
            if spec.is_pub {
                emit_cheat(
                    findings,
                    rel_file,
                    Span::call_site(),
                    format!(
                        "public `#[cfg(kani)]` helper `{name}` applies `kani::assume` to caller-supplied parameter"
                    ),
                );
            } else if !spec.called {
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

fn extract_param_names(inputs: &Punctuated<FnArg, Token![,]>) -> Vec<String> {
    inputs
        .iter()
        .filter_map(|arg| match arg {
            FnArg::Typed(pat_type) => collect_pat_idents(&pat_type.pat).into_iter().next(),
            FnArg::Receiver(_) => None,
        })
        .collect()
}

fn find_assumed_param_indices(param_names: &[String], block: &syn::Block) -> BTreeSet<usize> {
    struct AssumeParamFinder<'a> {
        param_names: &'a [String],
        indices: BTreeSet<usize>,
    }

    impl<'ast> Visit<'ast> for AssumeParamFinder<'_> {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            record_assume_param_hits(self.param_names, node, &mut self.indices);
            visit::visit_expr_call(self, node);
        }
    }

    let mut finder = AssumeParamFinder {
        param_names,
        indices: BTreeSet::new(),
    };
    finder.visit_block(block);
    finder.indices
}

fn record_assume_param_hits(
    param_names: &[String],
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
        if let Some(pos) = param_names.iter().position(|param| param == &ident) {
            indices.insert(pos);
        }
    }
}

pub(super) fn check_forbidden_use_admit_assume(
    rel_file: &str,
    root_tree: &UseTree,
    findings: &mut Vec<Finding>,
) {
    let mut stack = vec![root_tree];
    while let Some(tree) = stack.pop() {
        match tree {
            UseTree::Path(path_node) => stack.push(&path_node.tree),
            UseTree::Group(group) => stack.extend(group.items.iter()),
            UseTree::Name(name_node)
                if matches!(name_node.ident.to_string().as_str(), "admit" | "assume") =>
            {
                emit_cheat(
                    findings,
                    rel_file,
                    name_node.ident.span(),
                    format!("importing `{}` via `use` is forbidden", name_node.ident),
                );
            }
            UseTree::Rename(rename_node)
                if matches!(rename_node.ident.to_string().as_str(), "admit" | "assume") =>
            {
                emit_cheat(
                    findings,
                    rel_file,
                    rename_node.ident.span(),
                    format!("aliasing `{}` via `use ... as ...` is forbidden", rename_node.ident),
                );
            }
            UseTree::Name(_) | UseTree::Rename(_) | UseTree::Glob(_) => {}
        }
    }
}

pub(super) fn is_admit_or_assume_path(ep: &syn::ExprPath) -> Option<String> {
    let last = ep.path.segments.last()?.ident.to_string();
    if last == "admit" || last == "assume" {
        Some(syn_path_normalized(&ep.path))
    } else {
        None
    }
}
