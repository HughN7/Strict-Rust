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
    if let Some(TokenTree::Ident(ident)) = trees.get(pos) {
        check_macro_cheat_ident(ctx, ident);
    }
    if let Some(TokenTree::Group(group)) = trees.get(pos) {
        stack.push(group.stream());
    }
    pos.saturating_add(1)
}

fn check_macro_cheat_ident(ctx: &mut MacroScanCtx<'_>, ident: &proc_macro2::Ident) {
    let name = ident.to_string();
    if matches!(
        name.as_str(),
        "admit" | "assume" | "external_body" | "assume_specification"
    ) {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            ident.span(),
            format!("suspicious proof-cheat token `{name}` inside macro invocation/definition is forbidden"),
        );
    }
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
            return syn::parse2::<syn::Ident>(list.tokens.clone()).is_ok_and(|id| id == "kani");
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
        if path != "cfg_attr" && path != "verifier" && path != "vstd::verifier" && path != "cfg" {
            continue;
        }
        if path == "cfg" && is_forbidden_cfg_not(&list.tokens) {
            emit_cheat(
                findings,
                rel_file,
                span,
                "proof-bypassing `#[cfg(not(kani))]` or `#[cfg(not(verus_keep_ghost))]` is forbidden",
            );
            continue;
        }
        if path == "cfg" {
            continue;
        }
        let skip_count = usize::from(path == "cfg_attr");
        match syn::parse::Parser::parse2(
            Punctuated::<Meta, Token![,]>::parse_terminated,
            list.tokens.clone(),
        ) {
            Ok(items) => pending.extend(items.into_iter().skip(skip_count)),
            Err(_) => scan_attr_tokens_fallback(rel_file, &list.tokens, findings),
        }
    }
}

fn is_forbidden_cfg_not(tokens: &TokenStream) -> bool {
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    matches!(
        (trees.first(), trees.get(1)),
        (Some(TokenTree::Ident(kw)), Some(TokenTree::Group(group)))
            if kw == "not"
                && syn::parse2::<syn::Ident>(group.stream())
                    .is_ok_and(|id| id == "kani" || id == "verus_keep_ghost")
    )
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

fn preceded_by_dot(trees: &[TokenTree], pos: usize) -> bool {
    pos > 0
        && matches!(
            trees.get(pos.saturating_sub(1)),
            Some(TokenTree::Punct(punct)) if punct.as_char() == '.'
        )
}
