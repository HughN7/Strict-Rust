use syn::visit::{self, Visit};
use syn::Attribute;

use crate::output::Finding;

use super::anti_cheat_helpers::{HelperTable, is_admit_or_assume_path};
use super::anti_cheat_macros::check_meta_for_cheat;
use super::shared::{emit_cheat, ident_unraw};

pub(super) fn collect_type_macros_and_exprs(
    ty: &syn::Type,
) -> (Vec<&syn::Macro>, Vec<&syn::Expr>) {
    let mut collector = TypeCollector::default();
    collector.visit_type(ty);
    (collector.macros, collector.exprs)
}

pub(super) fn collect_pat_type_macros_and_exprs(
    pat: &syn::Pat,
) -> (Vec<&syn::Macro>, Vec<&syn::Expr>) {
    let mut collector = TypeCollector::default();
    collector.visit_pat(pat);
    (collector.macros, collector.exprs)
}

pub(super) fn collect_sig_type_macros_and_exprs(
    sig: &syn::Signature,
) -> (Vec<&syn::Macro>, Vec<&syn::Expr>) {
    let mut collector = TypeCollector::default();
    collector.visit_signature(sig);
    (collector.macros, collector.exprs)
}

pub(super) fn collect_path_type_macros_and_exprs<'a>(
    qself: Option<&'a syn::QSelf>,
    path: &'a syn::Path,
) -> (Vec<&'a syn::Macro>, Vec<&'a syn::Expr>) {
    let mut collector = TypeCollector::default();
    if let Some(qself_node) = qself {
        collector.visit_type(&qself_node.ty);
    }
    collector.visit_path(path);
    (collector.macros, collector.exprs)
}

pub(super) fn collect_turbofish_macros_and_exprs(
    turbofish: &syn::AngleBracketedGenericArguments,
) -> (Vec<&syn::Macro>, Vec<&syn::Expr>) {
    let mut collector = TypeCollector::default();
    collector.visit_angle_bracketed_generic_arguments(turbofish);
    (collector.macros, collector.exprs)
}

#[derive(Default)]
struct TypeCollector<'ast> {
    macros: Vec<&'ast syn::Macro>,
    exprs: Vec<&'ast syn::Expr>,
}

impl<'ast> Visit<'ast> for TypeCollector<'ast> {
    fn visit_type_macro(&mut self, node: &'ast syn::TypeMacro) {
        self.macros.push(&node.mac);
        visit::visit_type_macro(self, node);
    }

    fn visit_type_array(&mut self, node: &'ast syn::TypeArray) {
        self.exprs.push(&node.len);
        visit::visit_type_array(self, node);
    }

    fn visit_generic_argument(&mut self, node: &'ast syn::GenericArgument) {
        if let syn::GenericArgument::Const(expr) = node {
            self.exprs.push(expr);
        }
        visit::visit_generic_argument(self, node);
    }

    fn visit_pat(&mut self, node: &'ast syn::Pat) {
        if let syn::Pat::Macro(pat_mac) = node {
            self.macros.push(&pat_mac.mac);
        }
        visit::visit_pat(self, node);
    }
}

pub(super) fn check_non_call_path(
    rel_file: &str,
    helpers: &HelperTable,
    ep: &syn::ExprPath,
    findings: &mut Vec<Finding>,
) {
    if let Some(norm) = is_admit_or_assume_path(ep) {
        let span = ep
            .path
            .segments
            .first()
            .map_or_else(proc_macro2::Span::call_site, |seg| seg.ident.span());
        emit_cheat(
            findings,
            rel_file,
            span,
            format!("non-call reference to `{norm}` is forbidden"),
        );
        return;
    }
    if let Some(last) = ep.path.segments.last() {
        let name = ident_unraw(&last.ident);
        let is_qualified =
            ep.qself.is_some() || ep.path.leading_colon.is_some() || ep.path.segments.len() > 1;
        if helpers.is_registered(&name, !is_qualified) {
            emit_cheat(
                findings,
                rel_file,
                last.ident.span(),
                format!("non-call reference to `#[cfg(kani)]` helper `{name}` is forbidden"),
            );
        }
    }
}

pub(super) fn check_attrs_for_cheat(rel_file: &str, attrs: &[Attribute], findings: &mut Vec<Finding>) {
    for attr in attrs {
        check_meta_for_cheat(rel_file, attr.meta.clone(), findings);
    }
}

pub(super) fn handle_block_item_stmt<'ast>(
    checker: &mut super::anti_cheat_scope::FnBodyChecker<'_, 'ast>,
    stmt_item: &'ast syn::Item,
) {
    if let syn::Item::Use(use_item) = stmt_item {
        super::anti_cheat_helpers::check_forbidden_use_admit_assume(
            checker.rel_file,
            &use_item.tree,
            checker.findings,
        );
        checker.helpers.record_use_tree(&use_item.tree);
        super::anti_cheat_assume::remove_shadowed_use_names(
            &use_item.tree,
            &mut checker.kani_any_aliases,
        );
        super::anti_cheat_assume::collect_kani_any_aliases_from_use(
            &use_item.tree,
            &mut checker.kani_any_aliases,
        );
    } else if let syn::Item::Fn(inner_fn) = stmt_item {
        let name = ident_unraw(&inner_fn.sig.ident);
        checker.kani_any_aliases.remove(&name);
        let is_proof = inner_fn
            .attrs
            .iter()
            .any(|attr| super::shared::syn_path_normalized(attr.path()) == "kani::proof");
        if is_proof {
            checker.helpers.record_proof_root(name);
        } else if checker.in_kani
            || super::anti_cheat_macros::has_kani_context_attr(&inner_fn.attrs)
        {
            let input = super::anti_cheat_helpers::HelperFnInput {
                name,
                vis: &inner_fn.vis,
                inputs: &inner_fn.sig.inputs,
                block: &inner_fn.block,
                is_trait_method: false,
                rel_file: checker.rel_file,
                span: inner_fn.sig.ident.span(),
            };
            checker.helpers.register_fn(input, checker.findings);
        }
    } else if let syn::Item::Trait(item_trait) = stmt_item {
        let mut reg = super::anti_cheat::HelperRegCtx {
            parent_in_kani: checker.in_kani,
            rel_file: checker.rel_file,
            helpers: checker.helpers,
            findings: checker.findings,
        };
        super::anti_cheat::register_trait_helpers(item_trait, &mut reg);
    } else if let syn::Item::Const(item_const) = stmt_item {
        checker.kani_any_aliases.remove(&ident_unraw(&item_const.ident));
    } else if let syn::Item::Static(item_static) = stmt_item {
        checker.kani_any_aliases.remove(&ident_unraw(&item_static.ident));
    } else if let syn::Item::Struct(item_struct) = stmt_item {
        checker.kani_any_aliases.remove(&ident_unraw(&item_struct.ident));
    }
}
