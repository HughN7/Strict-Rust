use proc_macro2::{TokenStream, TokenTree};
use syn::Meta;

use super::{FileScanner, ident_name, last_segment_name};

pub(super) fn check_cfg_meta_in_src(scanner: &mut FileScanner<'_>, list: &syn::MetaList) {
    if !scanner.is_in_src || is_protected_test_file(&scanner.member_rel_path) {
        return;
    }
    if cfg_tokens_enable_test(&list.tokens) {
        scanner.emit(
            "SR-T-NAMES",
            list.path
                .segments
                .first()
                .map_or_else(proc_macro2::Span::call_site, |seg| seg.ident.span()),
            "`#[cfg(...)]` gating on `test` in unprotected source file is forbidden",
            "move unit tests into external `src/**/tests.rs` declared via plain `#[cfg(test)] mod tests;`",
        );
    }
}

pub(super) fn check_cfg_attr_not_test_any_empty(
    scanner: &mut FileScanner<'_>,
    span: proc_macro2::Span,
    tokens: &TokenStream,
) {
    if !scanner.is_in_src || is_protected_test_file(&scanner.member_rel_path) {
        return;
    }
    let Ok(items) = syn::parse::Parser::parse2(
        syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated,
        tokens.clone(),
    ) else {
        return;
    };
    let Some(cond) = items.first() else {
        return;
    };
    let cond_negates_test = match cond {
        Meta::List(list) if last_segment_name(&list.path).as_deref() == Some("not") => {
            cfg_tokens_enable_test(&list.tokens)
        }
        Meta::Path(_) | Meta::List(_) | Meta::NameValue(_) => false,
    };
    if !cond_negates_test {
        return;
    }
    for nested in items.into_iter().skip(1) {
        if let Meta::List(list) = nested
            && last_segment_name(&list.path).as_deref() == Some("cfg")
            && is_empty_any_cfg(&list.tokens)
        {
            scanner.emit(
                "SR-T-NAMES",
                span,
                "`#[cfg_attr(not(test), cfg(any()))]` hides test-only code in unprotected source files",
                "move unit tests into external `src/**/tests.rs` declared via plain `#[cfg(test)] mod tests;`",
            );
        }
    }
}

fn is_empty_any_cfg(tokens: &TokenStream) -> bool {
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    matches!(
        trees.as_slice(),
        [TokenTree::Ident(ident), TokenTree::Group(group)]
            if ident_name(ident) == "any" && group.stream().is_empty()
    )
}

pub(super) fn is_exact_cfg_test_attr(attr: &syn::Attribute) -> bool {
    let Meta::List(list) = &attr.meta else {
        return false;
    };
    if list.path.segments.len() != 1
        || last_segment_name(&list.path).as_deref() != Some("cfg")
    {
        return false;
    }
    syn::parse2::<syn::Ident>(list.tokens.clone()).is_ok_and(|pred| ident_name(&pred) == "test")
}

pub(super) fn cfg_tokens_enable_test(tokens: &TokenStream) -> bool {
    let mut stack: Vec<(TokenStream, bool)> = vec![(tokens.clone(), false)];
    while let Some((stream, negated)) = stack.pop() {
        let trees: Vec<TokenTree> = stream.into_iter().collect();
        if cfg_slice_enables_test(&trees, negated, &mut stack) {
            return true;
        }
    }
    false
}

fn cfg_slice_enables_test(
    trees: &[TokenTree],
    negated: bool,
    stack: &mut Vec<(TokenStream, bool)>,
) -> bool {
    let mut idx: usize = 0;
    while let Some(tree) = trees.get(idx) {
        if let TokenTree::Group(group) = tree {
            stack.push((group.stream(), negated));
            idx = idx.saturating_add(1);
            continue;
        }
        let TokenTree::Ident(ident) = tree else {
            idx = idx.saturating_add(1);
            continue;
        };
        let name = ident_name(ident);
        if name == "not"
            && let Some(TokenTree::Group(group)) = trees.get(idx.saturating_add(1))
        {
            stack.push((group.stream(), !negated));
            idx = idx.saturating_add(2);
            continue;
        }
        if name == "test" && !negated {
            return true;
        }
        idx = idx.saturating_add(1);
    }
    false
}

pub(super) fn is_protected_test_file(member_rel_path: &str) -> bool {
    let cmp = if cfg!(any(windows, target_os = "macos")) {
        member_rel_path.to_ascii_lowercase()
    } else {
        member_rel_path.to_owned()
    };
    cmp == "tests.rs"
        || cmp.ends_with("/tests.rs")
        || cmp.starts_with("tests/")
        || cmp.contains("/tests/")
        || cmp.starts_with("src/tests/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfg_tokens_enable_test_handles_polarity_and_nesting() {
        for expr in ["test", "any(unix, test)", "not(not(test))"] {
            let stream: TokenStream = expr.parse().unwrap();
            assert!(cfg_tokens_enable_test(&stream), "expected true for `{expr}`");
        }
        for expr in ["not(test)", "not(any(test, unix))", "feature = \"test\""] {
            let stream: TokenStream = expr.parse().unwrap();
            assert!(!cfg_tokens_enable_test(&stream), "expected false for `{expr}`");
        }
    }

    #[test]
    fn is_protected_test_file_matches_expected_paths() {
        for path in [
            "tests.rs",
            "src/tests.rs",
            "src/sub/tests.rs",
            "tests/a.rs",
            "src/tests/a.rs",
            "src/sub/tests/a.rs",
        ] {
            assert!(is_protected_test_file(path), "expected protected: `{path}`");
        }
        for path in ["src/lib.rs", "src/my_tests.rs", "src/tests_helper.rs"] {
            assert!(!is_protected_test_file(path), "expected unprotected: `{path}`");
        }
    }

    #[test]
    fn is_empty_any_cfg_detects_only_empty_any() {
        let empty: TokenStream = "any()".parse().unwrap();
        assert!(is_empty_any_cfg(&empty));
        for expr in ["any(unix)", "all()"] {
            let stream: TokenStream = expr.parse().unwrap();
            assert!(!is_empty_any_cfg(&stream), "expected false for `{expr}`");
        }
    }
}
