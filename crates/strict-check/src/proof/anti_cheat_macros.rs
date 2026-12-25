use std::path::PathBuf;

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Meta, Token};

use crate::output::Finding;
use crate::scanner::macros::extract_macro_attr_stream;

use super::anti_cheat_assume::{ScopeState, validate_kani_assume_tokens};
use super::shared::{
    IncludeRef, emit_cheat, extract_attr_mod_paths, is_forbidden_cheat_attr, read_colon_path,
    scan_attr_tokens_fallback, syn_path_normalized,
};

pub(super) struct MacroScanCtx<'a> {
    pub rel_file: &'a str,
    pub in_kani: bool,
    pub scope: &'a ScopeState,
    pub is_macro_def: bool,
    pub findings: &'a mut Vec<Finding>,
}

pub(super) fn scan_macro_stream(ctx: &mut MacroScanCtx<'_>, root_stream: &TokenStream) {
    let mut stack = vec![root_stream.clone()];
    while let Some(stream) = stack.pop() {
        let trees: Vec<TokenTree> = stream.into_iter().collect();
        let mut pos: usize = 0;
        while pos < trees.len() {
            pos = step_macro_tree(ctx, &trees, pos, &mut stack);
        }
    }
}

fn step_macro_tree(
    ctx: &mut MacroScanCtx<'_>,
    trees: &[TokenTree],
    pos: usize,
    stack: &mut Vec<TokenStream>,
) -> usize {
    if let Some((advance, attr_stream, _is_inner)) = extract_macro_attr_stream(trees, pos) {
        check_macro_attr_stream(ctx.rel_file, &attr_stream, ctx.findings);
        return pos.saturating_add(advance);
    }
    if let Some(next_pos) = try_scan_macro_call(ctx, trees, pos, stack) {
        return next_pos;
    }
    if let Some(TokenTree::Group(group)) = trees.get(pos) {
        stack.push(group.stream());
    }
    pos.saturating_add(1)
}

pub(super) fn has_kani_context_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let norm = syn_path_normalized(attr.path());
        if norm == "kani::proof" {
            return true;
        }
        if norm == "cfg"
            && let Meta::List(list) = &attr.meta
        {
            return cfg_tokens_contain_kani(&list.tokens);
        }
        false
    })
}

pub(super) fn collect_all_includes(syntax: &syn::File) -> Vec<IncludeRef> {
    struct Collector {
        targets: Vec<IncludeRef>,
    }

    impl<'ast> Visit<'ast> for Collector {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            for rel_path in extract_attr_mod_paths(&node.attrs) {
                self.targets.push(IncludeRef {
                    rel_path,
                    is_mod_path: true,
                });
            }
            visit::visit_item_mod(self, node);
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if node
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "include")
                && let Ok(lit) = syn::parse2::<syn::LitStr>(node.tokens.clone())
            {
                self.targets.push(IncludeRef {
                    rel_path: PathBuf::from(lit.value()),
                    is_mod_path: false,
                });
            }
            visit::visit_macro(self, node);
        }
    }

    let mut collector = Collector {
        targets: Vec::new(),
    };
    collector.visit_file(syntax);
    collector.targets
}

fn check_macro_attr_stream(rel_file: &str, attr_stream: &TokenStream, findings: &mut Vec<Finding>) {
    match syn::parse2::<Meta>(attr_stream.clone()) {
        Ok(meta) => check_meta_for_cheat(rel_file, meta, findings),
        Err(_) => scan_attr_tokens_fallback(rel_file, attr_stream, findings),
    }
}

pub(super) fn check_meta_for_cheat(
    rel_file: &str,
    initial: Meta,
    findings: &mut Vec<Finding>,
) {
    let mut pending = vec![initial];
    while let Some(meta) = pending.pop() {
        let path = syn_path_normalized(meta.path());
        let span = meta
            .path()
            .segments
            .first()
            .map_or_else(Span::call_site, |seg| seg.ident.span());
        if is_forbidden_cheat_attr(&path) {
            emit_cheat(
                findings,
                rel_file,
                span,
                format!("proof-cheat attribute `#[{path}]` is forbidden"),
            );
            continue;
        }
        let Meta::List(list) = meta else {
            continue;
        };
        if path != "cfg_attr" {
            continue;
        }
        match syn::parse::Parser::parse2(
            Punctuated::<Meta, Token![,]>::parse_terminated,
            list.tokens.clone(),
        ) {
            Ok(items) => pending.extend(items.into_iter().skip(1)),
            Err(_) => scan_attr_tokens_fallback(rel_file, &list.tokens, findings),
        }
    }
}

fn try_scan_macro_call(
    ctx: &mut MacroScanCtx<'_>,
    trees: &[TokenTree],
    pos: usize,
    stack: &mut Vec<TokenStream>,
) -> Option<usize> {
    if !matches!(trees.get(pos), Some(TokenTree::Ident(_))) || preceded_by_dot(trees, pos) {
        return None;
    }
    let (segments, span, next_pos) = read_colon_path(trees, pos)?;
    let Some(TokenTree::Group(group)) = trees.get(next_pos) else {
        return None;
    };
    if group.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let joined = segments.join("::");
    check_macro_call_cheat(ctx, &joined, span, &group.stream());
    stack.push(group.stream());
    Some(next_pos.saturating_add(1))
}

fn check_macro_call_cheat(
    ctx: &mut MacroScanCtx<'_>,
    joined: &str,
    span: Span,
    args_stream: &TokenStream,
) {
    if joined == "admit" || joined.ends_with("::admit") {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            format!("proof-cheat call `{joined}(...)` inside macro is forbidden"),
        );
        return;
    }
    if joined == "assume" || joined.ends_with("::assume") {
        if joined != "kani::assume" {
            emit_cheat(
                ctx.findings,
                ctx.rel_file,
                span,
                format!("bare or non-Kani `{joined}(...)` inside macro is forbidden"),
            );
            return;
        }
        if let Some(reason) =
            validate_kani_assume_tokens(args_stream, ctx.in_kani, ctx.scope, ctx.is_macro_def)
        {
            emit_cheat(ctx.findings, ctx.rel_file, span, reason);
        }
    }
}

fn cfg_tokens_contain_kani(root_tokens: &TokenStream) -> bool {
    let mut stack = vec![root_tokens.clone()];
    while let Some(tokens) = stack.pop() {
        if cfg_chunk_contains_kani(&tokens, &mut stack) {
            return true;
        }
    }
    false
}

fn cfg_chunk_contains_kani(tokens: &TokenStream, stack: &mut Vec<TokenStream>) -> bool {
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut pos: usize = 0;
    while let Some(tree) = trees.get(pos) {
        let TokenTree::Ident(ident) = tree else {
            pos = pos.saturating_add(1);
            continue;
        };
        if ident == "kani" {
            return true;
        }
        if (ident == "any" || ident == "all")
            && let Some(TokenTree::Group(group)) = trees.get(pos.saturating_add(1))
        {
            stack.push(group.stream());
        }
        if ident == "not" && matches!(trees.get(pos.saturating_add(1)), Some(TokenTree::Group(_))) {
            pos = pos.saturating_add(2);
            continue;
        }
        pos = pos.saturating_add(1);
    }
    false
}

fn preceded_by_dot(trees: &[TokenTree], pos: usize) -> bool {
    pos > 0
        && matches!(
            trees.get(pos.saturating_sub(1)),
            Some(TokenTree::Punct(punct)) if punct.as_char() == '.'
        )
}
