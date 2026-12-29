use std::path::PathBuf;

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use syn::{LitStr, Meta};

use super::{FileScanner, IncludedRef, ident_name, path_to_string};

struct MacroWalkState {
    stack: Vec<TokenStream>,
    metas: Vec<Meta>,
}

pub(super) fn collect_macro_metas(
    scanner: &mut FileScanner<'_>,
    root_tokens: &TokenStream,
) -> Vec<Meta> {
    let mut state = MacroWalkState {
        stack: vec![root_tokens.clone()],
        metas: Vec::new(),
    };
    let mut trees: Vec<TokenTree> = Vec::new();
    let mut idx: usize = 0;

    loop {
        let Some(tree) = trees.get(idx) else {
            let Some(next_stream) = state.stack.pop() else {
                break;
            };
            trees = next_stream.into_iter().collect();
            idx = 0;
            continue;
        };
        if let Some(advance) = try_step_macro_attr(scanner, &trees, idx, &mut state) {
            idx = idx.saturating_add(advance);
            continue;
        }
        if let Some(advance) = try_scan_macro_keyword_or_call(scanner, &trees, idx) {
            idx = idx.saturating_add(advance);
            continue;
        }
        if let TokenTree::Group(group) = tree {
            state.stack.push(group.stream());
        }
        idx = idx.saturating_add(1);
    }
    state.metas
}

fn try_step_macro_attr(
    scanner: &mut FileScanner<'_>,
    trees: &[TokenTree],
    idx: usize,
    state: &mut MacroWalkState,
) -> Option<usize> {
    if let Some((advance, span)) = detect_dynamic_macro_attr(trees, idx) {
        scanner.emit(
            "SR-S-PARSE",
            span,
            "macro-synthesized dynamic attribute `#[$...]` is forbidden",
            "avoid synthesizing attribute names or arguments with macro metavariables",
        );
        return Some(advance);
    }
    let (advance, attr_stream, is_inner) = extract_macro_attr_stream(trees, idx)?;
    let Ok(meta) = syn::parse2::<Meta>(attr_stream.clone()) else {
        state.stack.push(attr_stream);
        return Some(advance);
    };
    if is_inner {
        super::attrs::check_meta_tree(scanner, meta, true);
    } else {
        if is_macro_path_attr(&meta) {
            scanner.emit(
                "SR-S-PARSE",
                trees.get(idx).map_or_else(Span::call_site, TokenTree::span),
                "macro-generated #[path] attribute is forbidden",
                "declare #[path] modules directly at top level without macros",
            );
        }
        state.metas.push(meta);
    }
    Some(advance)
}

fn is_macro_path_attr(meta: &Meta) -> bool {
    if path_to_string(meta.path()) == "path" {
        return true;
    }
    matches!(meta, Meta::List(list) if path_to_string(&list.path) == "cfg_attr" && cfg_attr_has_path_meta(&list.tokens))
}

pub(super) fn cfg_attr_has_path_meta(root_tokens: &TokenStream) -> bool {
    let mut stack = vec![root_tokens.clone()];
    while let Some(tokens) = stack.pop() {
        let Ok(metas) = syn::parse::Parser::parse2(
            syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated,
            tokens.clone(),
        ) else {
            if raw_cfg_attr_has_path_assign(&tokens) {
                return true;
            }
            continue;
        };
        if step_cfg_attr_path_metas(metas, &mut stack) {
            return true;
        }
    }
    false
}

fn step_cfg_attr_path_metas(
    metas: syn::punctuated::Punctuated<Meta, syn::Token![,]>,
    stack: &mut Vec<TokenStream>,
) -> bool {
    for meta in metas.into_iter().skip(1) {
        if path_to_string(meta.path()) == "path" {
            return true;
        }
        if let Meta::List(inner) = meta
            && path_to_string(&inner.path) == "cfg_attr"
        {
            stack.push(inner.tokens);
        }
    }
    false
}

fn raw_cfg_attr_has_path_assign(tokens: &TokenStream) -> bool {
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let Some(comma_pos) = trees
        .iter()
        .position(|tree| matches!(tree, TokenTree::Punct(punct) if punct.as_char() == ','))
    else {
        return false;
    };
    let tail = trees.get(comma_pos.saturating_add(1)..).unwrap_or(&[]);
    tail.windows(2).any(|pair| {
        matches!(pair.first(), Some(TokenTree::Ident(id)) if ident_name(id) == "path")
            && matches!(pair.get(1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
    })
}

fn detect_dynamic_macro_attr(trees: &[TokenTree], idx: usize) -> Option<(usize, Span)> {
    let TokenTree::Punct(pound) = trees.get(idx)? else {
        return None;
    };
    if pound.as_char() != '#' {
        return None;
    }
    let (advance, stream, is_inner) = extract_bracket_attr_stream(trees, idx)?;
    let mut attr_iter = stream.into_iter();
    if !matches!(attr_iter.next(), Some(TokenTree::Punct(punct)) if punct.as_char() == '$') {
        return None;
    }
    if is_inner {
        return Some((advance, pound.span()));
    }
    let _ident_tok = attr_iter.next();
    let third = attr_iter.next()?;
    let is_meta_matcher = matches!(
        third,
        TokenTree::Punct(ref punct)
            if punct.as_char() == ':' && punct.spacing() == proc_macro2::Spacing::Alone
    ) && matches!(
        attr_iter.next(),
        Some(TokenTree::Ident(ref kind)) if ident_name(kind) == "meta"
    ) && attr_iter.next().is_none();
    if is_meta_matcher {
        return None;
    }
    Some((advance, pound.span()))
}

pub(crate) fn extract_macro_attr_stream(
    trees: &[TokenTree],
    idx: usize,
) -> Option<(usize, TokenStream, bool)> {
    let TokenTree::Punct(pound) = trees.get(idx)? else {
        return None;
    };
    if pound.as_char() != '#' {
        return None;
    }
    let (advance, stream, is_inner) = extract_bracket_attr_stream(trees, idx)?;
    if matches!(stream.clone().into_iter().next(), Some(TokenTree::Punct(punct)) if punct.as_char() == '$') {
        return None;
    }
    Some((advance, stream, is_inner))
}

fn extract_bracket_attr_stream(
    trees: &[TokenTree],
    idx: usize,
) -> Option<(usize, TokenStream, bool)> {
    let next = trees.get(idx.saturating_add(1))?;
    if let TokenTree::Group(group) = next
        && group.delimiter() == Delimiter::Bracket
    {
        return Some((2, group.stream(), false));
    }
    if let TokenTree::Punct(bang) = next
        && bang.as_char() == '!'
        && let Some(TokenTree::Group(group)) = trees.get(idx.saturating_add(2))
        && group.delimiter() == Delimiter::Bracket
    {
        return Some((3, group.stream(), true));
    }
    None
}

fn try_scan_macro_keyword_or_call(
    scanner: &mut FileScanner<'_>,
    trees: &[TokenTree],
    idx: usize,
) -> Option<usize> {
    if is_dynamic_macro_bang(trees, idx) {
        scanner.emit(
            "SR-S-PARSE",
            trees.get(idx).map_or_else(Span::call_site, TokenTree::span),
            "macro-synthesized dynamic macro call `$...!` is forbidden",
            "invoke explicit macro names instead of metavariable macro dispatch",
        );
        return Some(3);
    }
    let TokenTree::Ident(ident) = trees.get(idx)? else {
        return None;
    };
    let name = ident_name(ident);
    if name == "unsafe" {
        scanner.emit("SR-S-UNSAFE", ident.span(), "`unsafe` token inside macro is forbidden", "remove `unsafe`; workspace source must be safe Rust");
        return Some(1);
    }
    if name == "use" {
        return scan_macro_use_stmt(scanner, trees, idx);
    }
    if let Some(advance) = scan_macro_attr_arg(scanner, trees, idx) {
        return Some(advance);
    }
    let Some(TokenTree::Punct(bang)) = trees.get(idx.saturating_add(1)) else {
        return None;
    };
    if bang.as_char() != '!' {
        return None;
    }
    if matches!(name.as_str(), "asm" | "global_asm" | "naked_asm") {
        scanner.emit("SR-S-NAKED", ident.span(), format!("inline assembly macro `{name}!` inside macro is forbidden"), "remove inline or global assembly macros");
        return Some(2);
    }
    if name == "include"
        && let Some(TokenTree::Group(group)) = trees.get(idx.saturating_add(2))
    {
        check_include_tokens(scanner, ident.span(), &group.stream());
        return Some(3);
    }
    None
}

fn is_dynamic_macro_bang(trees: &[TokenTree], idx: usize) -> bool {
    if !matches!(trees.get(idx), Some(TokenTree::Punct(p)) if p.as_char() == '$') {
        return false;
    }
    if matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Ident(_)))
        && matches!(trees.get(idx.saturating_add(2)), Some(TokenTree::Punct(bang)) if bang.as_char() == '!')
    {
        return true;
    }
    let is_rep_group = matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis);
    if !is_rep_group {
        return false;
    }
    let after = trees.get(idx.saturating_add(2));
    let is_direct_rep = matches!(after, Some(TokenTree::Punct(p)) if matches!(p.as_char(), '+' | '*'))
        && matches!(trees.get(idx.saturating_add(3)), Some(TokenTree::Punct(bang)) if bang.as_char() == '!');
    let is_sep_rep = matches!(after, Some(TokenTree::Punct(p)) if p.as_char() == ':')
        && matches!(trees.get(idx.saturating_add(3)), Some(TokenTree::Punct(p)) if matches!(p.as_char(), '+' | '*'))
        && matches!(trees.get(idx.saturating_add(4)), Some(TokenTree::Punct(bang)) if bang.as_char() == '!');
    is_direct_rep || is_sep_rep
}

fn scan_macro_use_stmt(
    scanner: &mut FileScanner<'_>,
    trees: &[TokenTree],
    idx: usize,
) -> Option<usize> {
    let mut end = idx.saturating_add(1);
    while let Some(tok) = trees.get(end) {
        if matches!(tok, TokenTree::Punct(p) if p.as_char() == ';') {
            end = end.saturating_add(1);
            break;
        }
        end = end.saturating_add(1);
    }
    let stream: TokenStream = trees.get(idx..end)?.iter().cloned().collect();
    if let Ok(item_use) = syn::parse2::<syn::ItemUse>(stream) {
        super::use_guard::check_forbidden_use_alias(scanner, &item_use.tree);
        return Some(end.saturating_sub(idx));
    }
    None
}

fn scan_macro_attr_arg(
    scanner: &mut FileScanner<'_>,
    trees: &[TokenTree],
    idx: usize,
) -> Option<usize> {
    let TokenTree::Ident(ident) = trees.get(idx)? else {
        return None;
    };
    let name = ident_name(ident);
    let is_method_dot = idx >= 2
        && matches!(trees.get(idx.saturating_sub(1)), Some(TokenTree::Punct(punct)) if punct.as_char() == '.')
        && matches!(
            trees.get(idx.saturating_sub(2)),
            Some(TokenTree::Ident(_) | TokenTree::Group(_) | TokenTree::Literal(_))
        );
    if let Some(advance) = check_macro_lint_or_test_arg(scanner, trees, idx, is_method_dot) {
        return Some(advance);
    }
    if scanner.is_in_src
        && matches!(name.as_str(), "mutants" | "cargo_mutants")
        && has_double_colon_skip_or_var(trees, idx)
    {
        scanner.emit("SR-S-MUTANTS-SKIP", ident.span(), "`mutants::skip` passed to macro in src/ is forbidden", "remove mutants::skip from macro arguments");
        return Some(4);
    }
    check_macro_path_or_doc_arg(scanner, trees, idx, is_method_dot)
}

fn check_macro_lint_or_test_arg(
    scanner: &mut FileScanner<'_>,
    trees: &[TokenTree],
    idx: usize,
    is_method_dot: bool,
) -> Option<usize> {
    if is_method_dot {
        return None;
    }
    let TokenTree::Ident(ident) = trees.get(idx)? else {
        return None;
    };
    let name = ident_name(ident);
    let unprotected_src =
        scanner.is_in_src && !super::tests_guard::is_protected_test_file(&scanner.member_rel_path);
    if unprotected_src && name == "test" {
        scanner.emit("SR-T-NAMES", ident.span(), "`test` attribute passed to macro in unprotected src/ is forbidden", "move tests into external `src/**/tests.rs` or `tests/`");
        return Some(1);
    }
    let Some(TokenTree::Group(group)) = trees.get(idx.saturating_add(1)) else {
        return None;
    };
    if group.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let (rule_id, msg) = match name.as_str() {
        "allow" => ("SR-S-ALLOW", "lint suppression `allow(...)` passed to macro is forbidden"),
        "warn" => ("SR-S-WARN", "lint downgrade `warn(...)` passed to macro is forbidden"),
        "expect" => ("SR-S-EXPECT", "lint suppression `expect(...)` passed to macro is forbidden"),
        "cfg" if unprotected_src && super::tests_guard::cfg_tokens_enable_test(&group.stream()) => {
            ("SR-T-NAMES", "`cfg(test)` passed to macro in unprotected src/ is forbidden")
        }
        _ => return None,
    };
    scanner.emit(rule_id, ident.span(), msg, "remove forbidden attribute from macro arguments");
    Some(1)
}

fn check_macro_path_or_doc_arg(
    scanner: &mut FileScanner<'_>,
    trees: &[TokenTree],
    idx: usize,
    is_method_dot: bool,
) -> Option<usize> {
    let TokenTree::Ident(ident) = trees.get(idx)? else {
        return None;
    };
    let name = ident_name(ident);
    let is_assign = matches!(
        trees.get(idx.saturating_add(1)),
        Some(TokenTree::Punct(punct)) if punct.as_char() == '='
    );
    if !is_assign {
        return None;
    }
    let is_let_lhs = idx > 0
        && matches!(trees.get(idx.saturating_sub(1)), Some(TokenTree::Ident(prev)) if ident_name(prev) == "let");
    if name == "path" && !is_method_dot && !is_let_lhs {
        scanner.emit(
            "SR-S-PARSE",
            ident.span(),
            "macro-generated or dynamic `path = ...` attribute is forbidden",
            "declare #[path = \"...\"] modules directly at top level without macros",
        );
        return Some(2);
    }
    if name == "doc" {
        scanner.emit("SR-S-DOCTEST", ident.span(), "macro-generated or dynamic `doc = ...` attribute is forbidden", "keep static doc comments inline without code blocks or macros");
        return Some(3);
    }
    None
}

fn has_double_colon_skip_or_var(trees: &[TokenTree], idx: usize) -> bool {
    let has_colons = matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Punct(p1)) if p1.as_char() == ':')
        && matches!(trees.get(idx.saturating_add(2)), Some(TokenTree::Punct(p2)) if p2.as_char() == ':');
    if !has_colons {
        return false;
    }
    matches!(trees.get(idx.saturating_add(3)), Some(TokenTree::Ident(name)) if ident_name(name) == "skip")
        || matches!(trees.get(idx.saturating_add(3)), Some(TokenTree::Punct(dollar)) if dollar.as_char() == '$')
}

pub(super) fn check_include_tokens(
    scanner: &mut FileScanner<'_>,
    span: Span,
    tokens: &TokenStream,
) {
    if let Ok(lit) = syn::parse2::<LitStr>(tokens.clone()) {
        scanner.included_paths.push(IncludedRef {
            rel_path: PathBuf::from(lit.value()),
            alt_rel_path: None,
            span: lit.span(),
            is_mod_path: false,
            mod_subdir: PathBuf::new(),
        });
        return;
    }
    scanner.emit(
        "SR-S-PARSE",
        span,
        "dynamic `include!` path is forbidden",
        "replace dynamic include! with a static string literal path inside the workspace",
    );
}
