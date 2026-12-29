use std::path::PathBuf;

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Meta, Token};

use crate::output::Finding;
use crate::scanner::macros::extract_macro_attr_stream;

use super::anti_cheat_assume::{ScopeState, validate_kani_assume_tokens};
use super::anti_cheat_collect::{has_metavar_cfg_attr, is_forbidden_macro_cheat_token};
use super::shared::{
    IncludeRef, cfg_tokens_forbid_proof_skip, emit_cheat, extract_attr_mod_paths, ident_unraw,
    is_forbidden_cheat_attr, read_colon_path, scan_attr_tokens_fallback, syn_path_normalized,
};

pub(super) struct MacroScanCtx<'a> {
    pub rel_file: &'a str,
    pub in_kani: bool,
    pub scope: &'a ScopeState,
    pub is_macro_def: bool,
    pub helpers: Option<&'a super::anti_cheat_helpers::HelperTable>,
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
        if has_metavar_cfg_attr(&attr_stream) {
            emit_cheat(
                ctx.findings,
                ctx.rel_file,
                trees.get(pos).map_or_else(Span::call_site, TokenTree::span),
                "macro-generated dynamic `#[cfg($...)]` or `#[cfg_attr($..., ...)]` can bypass verification",
            );
        }
        match syn::parse2::<Meta>(attr_stream.clone()) {
            Ok(meta) => check_meta_for_cheat(ctx.rel_file, meta, ctx.findings),
            Err(_) => scan_attr_tokens_fallback(ctx.rel_file, &attr_stream, ctx.findings),
        }
        return pos.saturating_add(advance);
    }
    if let Some(next_pos) = try_scan_macro_call(ctx, trees, pos, stack) {
        return next_pos;
    }
    if let Some(next_pos) = try_scan_qualified_include(ctx, trees, pos) {
        return next_pos;
    }
    if let Some(TokenTree::Ident(ident)) = trees.get(pos) {
        check_macro_cheat_ident(ctx, ident);
        check_macro_nested_include(ctx, trees, pos, ident);
    }
    if let Some(TokenTree::Group(group)) = trees.get(pos) {
        stack.push(group.stream());
    }
    pos.saturating_add(1)
}

fn try_scan_qualified_include(
    ctx: &mut MacroScanCtx<'_>,
    trees: &[TokenTree],
    pos: usize,
) -> Option<usize> {
    if !matches!(trees.get(pos), Some(TokenTree::Ident(_))) || preceded_by_dot(trees, pos) {
        return None;
    }
    let (segments, span, next_pos) = read_colon_path(trees, pos)?;
    if segments.last().map(String::as_str) != Some("include") {
        return None;
    }
    let followed_by_bang = matches!(
        trees.get(next_pos),
        Some(TokenTree::Punct(punct)) if punct.as_char() == '!'
    );
    let is_indirection = super::pure_core_macros::is_isolated_macro_arg(trees, pos, next_pos);
    if followed_by_bang || is_indirection {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            "macro-nested or macro-generated `include!(...)` cannot be verified by anti-cheat scanner",
        );
    }
    Some(next_pos)
}

fn check_macro_nested_include(
    ctx: &mut MacroScanCtx<'_>,
    trees: &[TokenTree],
    pos: usize,
    ident: &proc_macro2::Ident,
) {
    if ident_unraw(ident) != "include" {
        return;
    }
    let followed_by_bang =
        matches!(trees.get(pos.saturating_add(1)), Some(TokenTree::Punct(punct)) if punct.as_char() == '!');
    let is_indirection =
        super::pure_core_macros::is_isolated_macro_arg(trees, pos, pos.saturating_add(1));
    if followed_by_bang || is_indirection {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            ident.span(),
            "macro-nested or macro-generated `include!(...)` cannot be verified by anti-cheat scanner",
        );
    }
}

fn check_macro_cheat_ident(ctx: &mut MacroScanCtx<'_>, ident: &proc_macro2::Ident) {
    let name = ident_unraw(ident);
    if is_forbidden_macro_cheat_token(&name) {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            ident.span(),
            format!("suspicious proof-cheat token `{name}` inside macro invocation/definition is forbidden"),
        );
    }
    if ctx.in_kani
        && !ctx.is_macro_def
        && let Some(helpers) = ctx.helpers
        && !helpers.candidate_names(&name, false).is_empty()
    {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            ident.span(),
            format!("macro invocation references parameter-assuming Kani helper `{name}`"),
        );
    }
}

pub(super) fn scoped_block_ref(expr: &syn::Expr) -> Option<(&syn::Block, bool)> {
    if let syn::Expr::Block(node) = expr {
        Some((&node.block, true))
    } else if let syn::Expr::Unsafe(node) = expr {
        Some((&node.block, true))
    } else if let syn::Expr::Loop(node) = expr {
        Some((&node.body, true))
    } else if let syn::Expr::TryBlock(node) = expr {
        Some((&node.block, false))
    } else if let syn::Expr::Async(node) = expr {
        Some((&node.block, false))
    } else if let syn::Expr::Const(node) = expr {
        Some((&node.block, false))
    } else {
        None
    }
}

pub(super) use super::anti_cheat_types::{
    collect_pat_type_macros_and_exprs, collect_path_type_macros_and_exprs,
    collect_sig_type_macros_and_exprs, collect_turbofish_macros_and_exprs,
    collect_type_macros_and_exprs,
};

pub(super) fn scan_sig_attrs(rel_file: &str, sig: &syn::Signature, findings: &mut Vec<Finding>) {
    struct SigAttrScanner<'a> {
        rel_file: &'a str,
        findings: &'a mut Vec<Finding>,
    }

    impl<'ast> Visit<'ast> for SigAttrScanner<'_> {
        fn visit_attribute(&mut self, node: &'ast Attribute) {
            check_meta_for_cheat(self.rel_file, node.meta.clone(), self.findings);
            visit::visit_attribute(self, node);
        }
    }

    let mut scanner = SigAttrScanner { rel_file, findings };
    scanner.visit_signature(sig);
}

pub(super) fn scan_body_attrs(rel_file: &str, block: &syn::Block, findings: &mut Vec<Finding>) {
    struct BodyAttrScanner<'a> {
        rel_file: &'a str,
        findings: &'a mut Vec<Finding>,
    }

    impl<'ast> Visit<'ast> for BodyAttrScanner<'_> {
        fn visit_attribute(&mut self, node: &'ast Attribute) {
            check_meta_for_cheat(self.rel_file, node.meta.clone(), self.findings);
            visit::visit_attribute(self, node);
        }
    }

    let mut scanner = BodyAttrScanner { rel_file, findings };
    scanner.visit_block(block);
}

pub(super) fn check_non_literal_include(
    rel_file: &str,
    mac: &syn::Macro,
    findings: &mut Vec<Finding>,
) {
    let is_include = mac
        .path
        .segments
        .last()
        .is_some_and(|seg| ident_unraw(&seg.ident) == "include");
    if is_include && syn::parse2::<syn::LitStr>(mac.tokens.clone()).is_err() {
        let span = mac
            .path
            .segments
            .first()
            .map_or_else(Span::call_site, |seg| seg.ident.span());
        emit_cheat(
            findings,
            rel_file,
            span,
            "non-literal `include!(...)` cannot be verified by anti-cheat scanner",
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
            return syn::parse2::<syn::Ident>(list.tokens.clone())
                .is_ok_and(|id| ident_unraw(&id) == "kani");
        }
        false
    })
}

pub(super) fn collect_all_includes(syntax: &syn::File) -> Vec<IncludeRef> {
    struct Collector {
        mod_dir_stack: Vec<PathBuf>,
        targets: Vec<IncludeRef>,
    }

    impl<'ast> Visit<'ast> for Collector {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            let cur_dir = current_mod_subdir(&self.mod_dir_stack);
            for rel_path in extract_attr_mod_paths(&node.attrs) {
                self.targets.push(IncludeRef {
                    mod_subdir: cur_dir.clone(),
                    rel_path,
                    alt_rel_path: None,
                    is_mod_path: true,
                });
            }
            if node.content.is_some() {
                self.mod_dir_stack.push(PathBuf::from(ident_unraw(&node.ident)));
                visit::visit_item_mod(self, node);
                self.mod_dir_stack.pop();
            } else {
                visit::visit_item_mod(self, node);
            }
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if node
                .path
                .segments
                .last()
                .is_some_and(|seg| ident_unraw(&seg.ident) == "include")
                && let Ok(lit) = syn::parse2::<syn::LitStr>(node.tokens.clone())
            {
                self.targets.push(IncludeRef {
                    mod_subdir: current_mod_subdir(&self.mod_dir_stack),
                    rel_path: PathBuf::from(lit.value()),
                    alt_rel_path: None,
                    is_mod_path: false,
                });
            }
            visit::visit_macro(self, node);
        }
    }

    let mut collector = Collector {
        mod_dir_stack: Vec::new(),
        targets: Vec::new(),
    };
    collector.visit_file(syntax);
    collector.targets
}

fn current_mod_subdir(stack: &[PathBuf]) -> PathBuf {
    let mut out = PathBuf::new();
    for seg in stack {
        out.push(seg);
    }
    out
}

struct MetaStepCtx<'a> {
    rel_file: &'a str,
    pending: Vec<(Meta, bool)>,
    findings: &'a mut Vec<Finding>,
}

pub(super) fn check_meta_for_cheat(
    rel_file: &str,
    initial: Meta,
    findings: &mut Vec<Finding>,
) {
    let mut ctx = MetaStepCtx {
        rel_file,
        pending: vec![(initial, false)],
        findings,
    };
    while let Some((meta, in_verifier)) = ctx.pending.pop() {
        step_meta_for_cheat(&mut ctx, meta, in_verifier);
    }
}

fn step_meta_for_cheat(ctx: &mut MetaStepCtx<'_>, meta: Meta, in_verifier: bool) {
    let path = syn_path_normalized(meta.path());
    let span = meta
        .path()
        .segments
        .first()
        .map_or_else(Span::call_site, |seg| seg.ident.span());
    if is_forbidden_cheat_attr(&path) || (in_verifier && path == "external") {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            format!("proof-cheat attribute `#[{path}]` is forbidden"),
        );
        return;
    }
    let Meta::List(list) = meta else {
        return;
    };
    if path == "cfg" {
        if cfg_tokens_forbid_proof_skip(&list.tokens) {
            emit_cheat(
                ctx.findings,
                ctx.rel_file,
                span,
                "proof-bypassing `#[cfg(...not(kani)...)]` or `#[cfg(...not(verus_keep_ghost)...)]` is forbidden",
            );
        }
        return;
    }
    if path != "cfg_attr" && path != "verifier" && path != "vstd::verifier" {
        return;
    }
    if path == "cfg_attr"
        && let Some(pred) = first_comma_segment(&list.tokens)
        && cfg_tokens_forbid_proof_skip(&pred)
    {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            "proof-bypassing `#[cfg_attr(...not(kani)...)]` or `#[cfg_attr(...not(verus_keep_ghost)...)]` is forbidden",
        );
    }
    let skip_count = usize::from(path == "cfg_attr");
    let child_in_verifier = in_verifier || path == "verifier" || path == "vstd::verifier";
    match syn::parse::Parser::parse2(
        Punctuated::<Meta, Token![,]>::parse_terminated,
        list.tokens.clone(),
    ) {
        Ok(items) => ctx.pending.extend(
            items
                .into_iter()
                .skip(skip_count)
                .map(|item| (item, child_in_verifier)),
        ),
        Err(_) => scan_attr_tokens_fallback(ctx.rel_file, &list.tokens, ctx.findings),
    }
}

fn first_comma_segment(tokens: &TokenStream) -> Option<TokenStream> {
    let mut out = TokenStream::new();
    for tree in tokens.clone() {
        if matches!(&tree, TokenTree::Punct(punct) if punct.as_char() == ',') {
            break;
        }
        out.extend(std::iter::once(tree));
    }
    if out.is_empty() { None } else { Some(out) }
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
    if joined == "cfg" {
        if cfg_tokens_forbid_proof_skip(args_stream) {
            emit_cheat(
                ctx.findings,
                ctx.rel_file,
                span,
                "proof-bypassing `cfg(...not(kani)...)` or `cfg(...not(verus_keep_ghost)...)` inside macro is forbidden",
            );
        }
        return;
    }
    if joined == "not"
        && super::shared::token_stream_has_ident_pub(args_stream, &["kani", "verus_keep_ghost"])
    {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            "proof-bypassing `not(kani)` or `not(verus_keep_ghost)` inside macro is forbidden",
        );
        return;
    }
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
        check_macro_assume_call(ctx, joined, span, args_stream);
        return;
    }
    let last = joined.rsplit("::").next().unwrap_or(joined);
    if last == "include" {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            "macro-nested or macro-generated `include!(...)` cannot be verified by anti-cheat scanner",
        );
    } else if is_forbidden_macro_cheat_token(last) {
        emit_cheat(
            ctx.findings,
            ctx.rel_file,
            span,
            format!("suspicious proof-cheat token `{last}` inside macro invocation/definition is forbidden"),
        );
    }
}

fn check_macro_assume_call(
    ctx: &mut MacroScanCtx<'_>,
    joined: &str,
    span: Span,
    args_stream: &TokenStream,
) {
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

fn preceded_by_dot(trees: &[TokenTree], pos: usize) -> bool {
    pos > 0
        && matches!(
            trees.get(pos.saturating_sub(1)),
            Some(TokenTree::Punct(punct)) if punct.as_char() == '.'
        )
}
