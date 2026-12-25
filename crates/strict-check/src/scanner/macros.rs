use std::path::PathBuf;

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use syn::{LitStr, Meta};

use super::{FileScanner, IncludedRef};

pub(super) fn collect_macro_metas(
    scanner: &mut FileScanner<'_>,
    root_tokens: &TokenStream,
) -> Vec<Meta> {
    let mut metas = Vec::new();
    let mut stack = vec![root_tokens.clone()];
    let mut trees: Vec<TokenTree> = Vec::new();
    let mut idx: usize = 0;

    loop {
        let Some(tree) = trees.get(idx) else {
            let Some(next_stream) = stack.pop() else {
                break;
            };
            trees = next_stream.into_iter().collect();
            idx = 0;
            continue;
        };
        if let Some((advance, attr_stream)) = extract_macro_attr_stream(&trees, idx) {
            push_attr_or_fallback(attr_stream, &mut metas, &mut stack);
            idx = idx.saturating_add(advance);
            continue;
        }
        if let Some(advance) = try_scan_macro_keyword_or_call(scanner, &trees, idx) {
            idx = idx.saturating_add(advance);
            continue;
        }
        if let TokenTree::Group(group) = tree {
            stack.push(group.stream());
        }
        idx = idx.saturating_add(1);
    }
    metas
}

fn push_attr_or_fallback(
    attr_stream: TokenStream,
    metas: &mut Vec<Meta>,
    stack: &mut Vec<TokenStream>,
) {
    match syn::parse2::<Meta>(attr_stream.clone()) {
        Ok(meta) => metas.push(meta),
        Err(_err) => stack.push(attr_stream),
    }
}

pub(crate) fn extract_macro_attr_stream(trees: &[TokenTree], idx: usize) -> Option<(usize, TokenStream)> {
    let TokenTree::Punct(pound) = trees.get(idx)? else {
        return None;
    };
    if pound.as_char() != '#' {
        return None;
    }
    let next = trees.get(idx.saturating_add(1))?;
    let (advance, stream) = if let TokenTree::Group(group) = next
        && group.delimiter() == Delimiter::Bracket
    {
        (2, group.stream())
    } else if let TokenTree::Punct(bang) = next
        && bang.as_char() == '!'
        && let Some(TokenTree::Group(group)) = trees.get(idx.saturating_add(2))
        && group.delimiter() == Delimiter::Bracket
    {
        (3, group.stream())
    } else {
        return None;
    };
    if matches!(
        stream.clone().into_iter().next(),
        Some(TokenTree::Punct(punct)) if punct.as_char() == '$'
    ) {
        return None;
    }
    Some((advance, stream))
}

fn try_scan_macro_keyword_or_call(
    scanner: &mut FileScanner<'_>,
    trees: &[TokenTree],
    idx: usize,
) -> Option<usize> {
    let TokenTree::Ident(ident) = trees.get(idx)? else {
        return None;
    };
    if ident == "unsafe" {
        scanner.emit(
            "SR-S-UNSAFE",
            ident.span(),
            "`unsafe` token inside macro is forbidden",
            "remove `unsafe`; workspace source must be safe Rust",
        );
        return Some(1);
    }
    let Some(TokenTree::Punct(bang)) = trees.get(idx.saturating_add(1)) else {
        return None;
    };
    if bang.as_char() != '!' {
        return None;
    }
    if ident == "asm" || ident == "global_asm" || ident == "naked_asm" {
        scanner.emit(
            "SR-S-NAKED",
            ident.span(),
            format!("inline assembly macro `{ident}!` inside macro is forbidden"),
            "remove inline or global assembly macros",
        );
        return Some(2);
    }
    if ident == "include"
        && let Some(TokenTree::Group(group)) = trees.get(idx.saturating_add(2))
    {
        check_include_tokens(scanner, ident.span(), &group.stream());
        return Some(3);
    }
    None
}

pub(super) fn check_include_tokens(
    scanner: &mut FileScanner<'_>,
    span: Span,
    tokens: &TokenStream,
) {
    if let Ok(lit) = syn::parse2::<LitStr>(tokens.clone()) {
        scanner.included_paths.push(IncludedRef {
            rel_path: PathBuf::from(lit.value()),
            span: lit.span(),
            is_mod_path: false,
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
