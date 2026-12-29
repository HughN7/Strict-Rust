use proc_macro2::{TokenStream, TokenTree};
use syn::Meta;

use super::{FileScanner, ident_name, last_segment_name};

pub(super) fn is_protected_test_file(rel_path: &str) -> bool {
    let cmp = if cfg!(any(windows, target_os = "macos")) {
        rel_path.to_ascii_lowercase()
    } else {
        rel_path.to_owned()
    };
    cmp == "tests.rs"
        || cmp.ends_with("/tests.rs")
        || cmp.starts_with("tests/")
        || cmp.contains("/tests/")
}

pub(super) fn check_disallowed_cfg_test_item(scanner: &mut FileScanner<'_>, item: &syn::Item) {
    let (item_attrs, is_external_mod_tests) = match item {
        syn::Item::Mod(item_mod) => {
            let has_path = item_mod
                .attrs
                .iter()
                .any(|attr| last_segment_name(attr.path()).as_deref() == Some("path"));
            let ok = item_mod.content.is_none()
                && ident_name(&item_mod.ident) == "tests"
                && !has_path;
            (item_mod.attrs.as_slice(), ok)
        }
        syn::Item::Const(node) => (node.attrs.as_slice(), false),
        syn::Item::Enum(node) => (node.attrs.as_slice(), false),
        syn::Item::ExternCrate(node) => (node.attrs.as_slice(), false),
        syn::Item::Fn(node) => (node.attrs.as_slice(), false),
        syn::Item::ForeignMod(node) => (node.attrs.as_slice(), false),
        syn::Item::Impl(node) => (node.attrs.as_slice(), false),
        syn::Item::Macro(node) => (node.attrs.as_slice(), false),
        syn::Item::Static(node) => (node.attrs.as_slice(), false),
        syn::Item::Struct(node) => (node.attrs.as_slice(), false),
        syn::Item::Trait(node) => (node.attrs.as_slice(), false),
        syn::Item::TraitAlias(node) => (node.attrs.as_slice(), false),
        syn::Item::Type(node) => (node.attrs.as_slice(), false),
        syn::Item::Union(node) => (node.attrs.as_slice(), false),
        syn::Item::Use(node) => (node.attrs.as_slice(), false),
        syn::Item::Verbatim(_) | _ => return,
    };
    if is_external_mod_tests {
        return;
    }
    for attr in item_attrs {
        let Some(name) = last_segment_name(attr.path()) else {
            continue;
        };
        if name == "cfg"
            && let Meta::List(list) = &attr.meta
            && cfg_tokens_enable_test(&list.tokens)
        {
            scanner.emit(
                "SR-T-NAMES",
                attr.bracket_token.span.open(),
                "inline `#[cfg(test)]` item in unprotected source file is forbidden",
                "move unit tests into external `src/**/tests.rs` declared via `#[cfg(test)] mod tests;`",
            );
        }
    }
}

fn cfg_tokens_enable_test(tokens: &TokenStream) -> bool {
    let mut stack: Vec<TokenStream> = vec![tokens.clone()];
    while let Some(stream) = stack.pop() {
        let trees: Vec<TokenTree> = stream.into_iter().collect();
        if cfg_slice_enables_test(&trees, &mut stack) {
            return true;
        }
    }
    false
}

fn cfg_slice_enables_test(trees: &[TokenTree], stack: &mut Vec<TokenStream>) -> bool {
    let mut idx: usize = 0;
    while let Some(tree) = trees.get(idx) {
        if let TokenTree::Group(group) = tree {
            stack.push(group.stream());
            idx = idx.saturating_add(1);
            continue;
        }
        let TokenTree::Ident(ident) = tree else {
            idx = idx.saturating_add(1);
            continue;
        };
        let name = ident_name(ident);
        if name == "not" && matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Group(_))) {
            idx = idx.saturating_add(2);
            continue;
        }
        if name == "test" {
            return true;
        }
        idx = idx.saturating_add(1);
    }
    false
}
