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

pub(super) fn check_forbidden_use_alias(scanner: &mut FileScanner<'_>, root_tree: &syn::UseTree) {
    let mut stack = vec![(String::new(), root_tree)];
    while let Some((prefix, tree)) = stack.pop() {
        match tree {
            syn::UseTree::Path(use_path) => push_use_path(&prefix, use_path, &mut stack),
            syn::UseTree::Group(use_group) => {
                stack.extend(use_group.items.iter().map(|item| (prefix.clone(), item)));
            }
            syn::UseTree::Rename(use_rename) => {
                emit_forbidden_use_alias(scanner, &prefix, &use_rename.ident);
            }
            syn::UseTree::Name(use_name) => {
                check_use_name_import(scanner, &prefix, &use_name.ident);
            }
            syn::UseTree::Glob(_) => {}
        }
    }
}

fn push_use_path<'a>(
    prefix: &str,
    use_path: &'a syn::UsePath,
    stack: &mut Vec<(String, &'a syn::UseTree)>,
) {
    let seg = ident_name(&use_path.ident);
    let next_prefix = if prefix.is_empty() {
        seg
    } else {
        format!("{prefix}::{seg}")
    };
    stack.push((next_prefix, &use_path.tree));
}

fn check_use_name_import(scanner: &mut FileScanner<'_>, prefix: &str, ident: &proc_macro2::Ident) {
    let full_name = ident_name(ident);
    if scanner.is_in_src
        && (prefix == "mutants" || prefix == "cargo_mutants")
        && full_name == "skip"
    {
        scanner.emit(
            "SR-S-MUTANTS-SKIP",
            ident.span(),
            "importing `mutants::skip` is forbidden in src/",
            "remove the mutants::skip import",
        );
    }
}

fn emit_forbidden_use_alias(scanner: &mut FileScanner<'_>, prefix: &str, ident: &proc_macro2::Ident) {
    let ident_str = ident_name(ident);
    let (rule_id, msg) = match ident_str.as_str() {
        "include" => ("SR-S-PARSE", "aliasing `include` macro is forbidden"),
        "asm" | "global_asm" | "naked_asm" => {
            ("SR-S-NAKED", "aliasing inline assembly macro is forbidden")
        }
        "allow" => ("SR-S-ALLOW", "aliasing `allow` attribute is forbidden"),
        "warn" => ("SR-S-WARN", "aliasing `warn` attribute is forbidden"),
        "expect" => ("SR-S-EXPECT", "aliasing `expect` attribute is forbidden"),
        "mutants" | "cargo_mutants" if scanner.is_in_src => {
            ("SR-S-MUTANTS-SKIP", "aliasing `mutants` crate is forbidden in src/")
        }
        "skip" if scanner.is_in_src && (prefix == "mutants" || prefix == "cargo_mutants") => {
            ("SR-S-MUTANTS-SKIP", "aliasing `mutants::skip` is forbidden in src/")
        }
        _ => return,
    };
    scanner.emit(rule_id, ident.span(), msg, "remove the alias import");
}

fn detect_dynamic_macro_attr(trees: &[TokenTree], idx: usize) -> Option<(usize, Span)> {
    let TokenTree::Punct(pound) = trees.get(idx)? else {
        return None;
    };
    if pound.as_char() != '#' {
        return None;
    }
    let (advance, stream, _) = extract_bracket_attr_stream(trees, idx)?;
    let mut attr_iter = stream.into_iter();
    if !matches!(attr_iter.next(), Some(TokenTree::Punct(punct)) if punct.as_char() == '$') {
        return None;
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
    if matches!(trees.get(idx), Some(TokenTree::Punct(p)) if p.as_char() == '$')
        && matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Ident(_)))
        && matches!(trees.get(idx.saturating_add(2)), Some(TokenTree::Punct(bang)) if bang.as_char() == '!')
    {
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

fn scan_macro_attr_arg(
    scanner: &mut FileScanner<'_>,
    trees: &[TokenTree],
    idx: usize,
) -> Option<usize> {
    let TokenTree::Ident(ident) = trees.get(idx)? else {
        return None;
    };
    let name = ident_name(ident);
    let prev_is_dot = idx > 0
        && matches!(trees.get(idx.saturating_sub(1)), Some(TokenTree::Punct(punct)) if punct.as_char() == '.');
    if !prev_is_dot && matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
        let rule = match name.as_str() {
            "allow" => Some(("SR-S-ALLOW", "lint suppression `allow(...)` passed to macro is forbidden")),
            "warn" => Some(("SR-S-WARN", "lint downgrade `warn(...)` passed to macro is forbidden")),
            "expect" => Some(("SR-S-EXPECT", "lint suppression `expect(...)` passed to macro is forbidden")),
            _ => None,
        };
        if let Some((rule_id, msg)) = rule {
            scanner.emit(rule_id, ident.span(), msg, "remove lint suppression or downgrade attributes from macro arguments");
            return Some(1);
        }
    }
    if scanner.is_in_src && matches!(name.as_str(), "mutants" | "cargo_mutants") && has_double_colon_skip_or_var(trees, idx) {
        scanner.emit("SR-S-MUTANTS-SKIP", ident.span(), "`mutants::skip` passed to macro in src/ is forbidden", "remove mutants::skip from macro arguments");
        return Some(4);
    }
    let prev_allows_path_attr = idx == 0
        || matches!(
            trees.get(idx.saturating_sub(1)),
            Some(TokenTree::Punct(punct)) if matches!(punct.as_char(), ',' | '(' | '[')
        );
    if name == "path"
        && prev_allows_path_attr
        && matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
    {
        scanner.emit(
            "SR-S-PARSE",
            ident.span(),
            "macro-generated or dynamic `path = ...` attribute is forbidden",
            "declare #[path = \"...\"] modules directly at top level without macros",
        );
        return Some(2);
    }
    if name == "doc"
        && matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
        && matches!(trees.get(idx.saturating_add(2)), Some(TokenTree::Ident(rhs)) if matches!(ident_name(rhs).as_str(), "include_str" | "concat"))
    {
        scanner.emit("SR-S-DOCTEST", ident.span(), "`doc = include_str!/concat!` passed to macro is forbidden", "keep doc comments inline without code blocks or dynamic macros");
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
