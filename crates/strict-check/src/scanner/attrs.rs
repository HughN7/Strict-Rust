use std::path::PathBuf;

use proc_macro2::{Span, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::{Lit, Meta, Token};

use crate::waiver::{ExpectContext, check_expect_attr};

use super::tests_guard::{check_cfg_attr_not_test_any_empty, check_cfg_meta_in_src, is_protected_test_file};
use super::{FileScanner, IncludedRef, ident_name, last_segment_name, path_to_string};

pub(super) fn check_meta_tree(scanner: &mut FileScanner<'_>, initial: Meta, is_inner: bool) {
    let mut pending = vec![initial];
    while let Some(current) = pending.pop() {
        match current {
            Meta::Path(path) => check_path_meta(scanner, &path),
            Meta::NameValue(name_value) => check_name_value_meta(scanner, &name_value),
            Meta::List(list) => check_list_meta(scanner, &list, is_inner, &mut pending),
        }
    }
}

fn check_path_meta(scanner: &mut FileScanner<'_>, path: &syn::Path) {
    let full = path_to_string(path);
    let span = path
        .segments
        .first()
        .map_or_else(Span::call_site, |segment| segment.ident.span());
    if full == "naked" {
        scanner.emit(
            "SR-S-NAKED",
            span,
            "naked function attribute is forbidden",
            "remove #[naked]; naked functions bypass safety checks",
        );
        return;
    }
    if scanner.is_in_src && is_mutants_skip_path(&full) {
        scanner.emit(
            "SR-S-MUTANTS-SKIP",
            span,
            "#[mutants::skip] is forbidden in src/",
            "remove #[mutants::skip]; record approved equivalents in .cargo/mutants.toml",
        );
        return;
    }
    if scanner.is_in_src
        && !is_protected_test_file(&scanner.member_rel_path)
        && last_segment_name(path).as_deref() == Some("test")
    {
        scanner.emit(
            "SR-T-NAMES",
            span,
            "inline `#[test]` in unprotected source file is forbidden",
            "move tests into external `src/**/tests.rs` or `tests/`",
        );
    }
}

fn check_name_value_meta(scanner: &mut FileScanner<'_>, name_value: &syn::MetaNameValue) {
    let full = path_to_string(&name_value.path);
    let span = name_value
        .path
        .segments
        .first()
        .map_or_else(Span::call_site, |segment| segment.ident.span());
    if full == "path" {
        if let syn::Expr::Lit(expr_lit) = &name_value.value
            && let Lit::Str(lit_str) = &expr_lit.lit
        {
            scanner.included_paths.push(IncludedRef {
                rel_path: PathBuf::from(lit_str.value()),
                alt_rel_path: None,
                span: lit_str.span(),
                is_mod_path: true,
                mod_subdir: scanner.current_mod_subdir(),
            });
        } else {
            scanner.emit(
                "SR-S-PARSE",
                span,
                "dynamic `#[path = ...]` attribute is forbidden",
                "use a static string literal path inside the workspace",
            );
        }
        return;
    }
    if full == "doc" {
        check_doc_expr(scanner, &name_value.value, span);
    }
}

fn check_doc_expr(scanner: &mut FileScanner<'_>, expr: &syn::Expr, span: Span) {
    let (doc_text, doc_span) = if let syn::Expr::Lit(expr_lit) = expr {
        let Lit::Str(lit_str) = &expr_lit.lit else {
            scanner.emit("SR-S-DOCTEST", span, "non-string #[doc = ...] attribute is forbidden", "use static /// or //! doc comments without code blocks");
            return;
        };
        (lit_str.value(), lit_str.span())
    } else if let syn::Expr::Macro(expr_macro) = expr {
        let mac_name = last_segment_name(&expr_macro.mac.path);
        if mac_name.as_deref() == Some("include_str") {
            scanner.emit("SR-S-DOCTEST", span, "#[doc = include_str!(...)] is forbidden because external doc files bypass doctest scanning", "remove #[doc = include_str!(...)] and keep documentation inline without code blocks");
            return;
        }
        if mac_name.as_deref() != Some("concat") {
            scanner.emit("SR-S-DOCTEST", span, "dynamic #[doc = macro!(...)] attribute is forbidden", "use static /// or //! doc comments without code blocks");
            return;
        }
        match extract_concat_literals(&expr_macro.mac.tokens) {
            Ok(joined) => (joined, span),
            Err(reason) => {
                scanner.emit("SR-S-DOCTEST", span, reason, "use static /// or //! doc comments without dynamic concat! or code blocks");
                return;
            }
        }
    } else {
        scanner.emit("SR-S-DOCTEST", span, "dynamic #[doc = ...] expression is forbidden", "use static /// or //! doc comments without code blocks");
        return;
    };

    if doc_text.split(['\n', '\r']).any(|line| {
        let stripped = strip_doc_containers(line).trim_start();
        stripped.starts_with("```") || stripped.starts_with("~~~")
    }) {
        scanner.emit("SR-S-DOCTEST", doc_span, "fenced code block found in doc comment (doctests escape Clippy and unsafe checks)", "remove fenced code blocks from /// and //! comments and put examples in tests/");
        return;
    }
    if doc_text
        .split(['\n', '\r'])
        .any(|line| line_has_indented_code(strip_doc_containers(line)))
    {
        scanner.emit("SR-S-DOCTEST", doc_span, "indented code block found in doc comment (doctests escape Clippy and unsafe checks)", "remove 4-space or tab-indented code blocks from /// and //! comments and put examples in tests/");
    }
}

fn check_list_meta(
    scanner: &mut FileScanner<'_>,
    list: &syn::MetaList,
    is_inner: bool,
    pending: &mut Vec<Meta>,
) {
    let full = path_to_string(&list.path);
    let last = last_segment_name(&list.path);
    let span = list
        .path
        .segments
        .first()
        .map_or_else(Span::call_site, |segment| segment.ident.span());

    match last.as_deref() {
        Some("allow") => {
            scanner.emit("SR-S-ALLOW", span, format!("lint suppression attribute `{full}(...)` is forbidden"), "fix the underlying lint violation instead of suppressing it");
        }
        Some("warn") => {
            scanner.emit("SR-S-WARN", span, format!("lint downgrade attribute `{full}(...)` is forbidden"), "remove the `warn(...)` attribute and fix the underlying lint violation");
        }
        Some("expect") => {
            let mut expect_ctx = ExpectContext {
                rel_path: &scanner.rel_path,
                waivers: scanner.waivers,
                today_ymd: scanner.today_ymd,
                is_inner,
                is_external_mod: scanner.in_external_mod_attr,
                findings: scanner.findings,
            };
            check_expect_attr(&mut expect_ctx, span, &list.tokens);
        }
        Some("cfg") => {
            check_cfg_meta_in_src(scanner, list);
        }
        Some(_) | None if full == "unsafe" => {
            scanner.emit("SR-S-UNSAFE", span, "#[unsafe(...)] attribute is forbidden", "remove the #[unsafe(...)] attribute; safe Rust only");
            if token_stream_contains_ident(&list.tokens, "naked") {
                scanner.emit("SR-S-NAKED", span, "#[unsafe(naked)] attribute is forbidden", "remove #[unsafe(naked)]; naked assembly is out of scope");
            }
        }
        Some(_) | None if full == "cfg_attr" => {
            check_cfg_attr_not_test_any_empty(scanner, span, &list.tokens);
            queue_or_scan_cfg_attr(scanner, span, &list.tokens, pending);
        }
        Some(_) | None if scanner.is_in_src && is_mutants_skip_path(&full) => {
            scanner.emit("SR-S-MUTANTS-SKIP", span, "#[mutants::skip] is forbidden in src/", "remove #[mutants::skip]; record approved equivalents in .cargo/mutants.toml");
        }
        Some(_) | None
            if scanner.is_in_src
                && !is_protected_test_file(&scanner.member_rel_path)
                && last.as_deref() == Some("test") =>
        {
            scanner.emit("SR-T-NAMES", span, "inline `#[test]` attribute in unprotected source file is forbidden", "move tests into external `src/**/tests.rs` or `tests/`");
        }
        Some(_) | None => {}
    }
}

fn queue_or_scan_cfg_attr(
    scanner: &mut FileScanner<'_>,
    span: Span,
    tokens: &TokenStream,
    pending: &mut Vec<Meta>,
) {
    let parsed = syn::parse::Parser::parse2(
        Punctuated::<Meta, Token![,]>::parse_terminated,
        tokens.clone(),
    );
    if let Ok(items) = parsed {
        for nested in items.into_iter().skip(1) {
            pending.push(nested);
        }
        return;
    }

    let fallback_checks = [
        ("allow", "SR-S-ALLOW", "cfg_attr contains `allow` suppression", "remove `allow` from cfg_attr and fix the underlying lint violation", false),
        ("warn", "SR-S-WARN", "cfg_attr contains `warn` downgrade attribute", "remove `warn` from cfg_attr and fix the underlying lint violation", false),
        ("expect", "SR-S-EXPECT", "cfg_attr contains `expect` suppression", "remove `expect` from cfg_attr and fix the underlying lint violation", false),
        ("unsafe", "SR-S-UNSAFE", "cfg_attr contains `unsafe` attribute", "remove `unsafe` from cfg_attr", false),
        ("naked", "SR-S-NAKED", "cfg_attr contains `naked` attribute", "remove `naked` from cfg_attr", false),
        ("path", "SR-S-PARSE", "cfg_attr contains dynamic or unparseable `path` attribute", "use a static literal #[path = \"...\"] outside macros", false),
        ("doc", "SR-S-DOCTEST", "cfg_attr contains dynamic or unparseable `doc` attribute", "use static literal doc comments outside macros", false),
        ("skip", "SR-S-MUTANTS-SKIP", "cfg_attr contains `skip` attribute in src/", "remove mutants::skip from cfg_attr", true),
    ];

    let is_in_src = scanner.is_in_src;
    for chunk in split_top_level_comma(tokens).into_iter().skip(1) {
        if let Ok(meta) = syn::parse2::<Meta>(chunk.clone()) {
            pending.push(meta);
            continue;
        }
        let matched = fallback_checks.iter().filter(|(ident, _, _, _, src_only)| {
            (!src_only || is_in_src) && token_stream_contains_ident(&chunk, ident)
        });
        for (_, rule, message, hint, _) in matched {
            scanner.emit(rule, span, *message, hint);
        }
    }
}

fn extract_concat_literals(tokens: &TokenStream) -> Result<String, &'static str> {
    let parsed = syn::parse::Parser::parse2(
        Punctuated::<syn::Expr, Token![,]>::parse_terminated,
        tokens.clone(),
    )
    .map_err(|_err| "dynamic #[doc = concat!(...)] attribute is forbidden")?;

    let mut out = String::new();
    for expr in parsed {
        let syn::Expr::Lit(expr_lit) = expr else {
            return Err("dynamic #[doc = concat!(...)] argument is forbidden");
        };
        append_lit_to_string(&expr_lit.lit, &mut out)?;
    }
    Ok(out)
}

pub(super) fn resolve_include_candidates(
    source_path: &std::path::Path,
    parent: &std::path::Path,
    inc: &super::IncludedRef,
) -> Vec<std::path::PathBuf> {
    if !inc.is_mod_path {
        return vec![parent.join(&inc.rel_path)];
    }
    let mut candidates = Vec::new();
    let parent_base = parent.join(&inc.mod_subdir);
    probe_dir_candidates(&parent_base, inc, &mut candidates);
    if let Some(stem_name) = source_path
        .file_stem()
        .and_then(|name| name.to_str())
        .filter(|name| !matches!(*name, "lib" | "main" | "mod"))
    {
        let stem_base = parent.join(stem_name).join(&inc.mod_subdir);
        probe_dir_candidates(&stem_base, inc, &mut candidates);
    }
    if candidates.is_empty() {
        candidates.push(parent_base.join(&inc.rel_path));
    }
    candidates
}

fn probe_dir_candidates(
    base_dir: &std::path::Path,
    inc: &super::IncludedRef,
    out: &mut Vec<std::path::PathBuf>,
) {
    let primary = base_dir.join(&inc.rel_path);
    if path_entry_exists(&primary) {
        if !out.contains(&primary) {
            out.push(primary);
        }
        return;
    }
    if let Some(alt_rel) = &inc.alt_rel_path {
        let alt_path = base_dir.join(alt_rel);
        if path_entry_exists(&alt_path) && !out.contains(&alt_path) {
            out.push(alt_path);
        }
    }
}

fn path_entry_exists(path: &std::path::Path) -> bool {
    path.exists() || std::fs::symlink_metadata(path).is_ok()
}

pub(super) fn check_non_src_include(
    ctx: &mut super::ScanCtx<'_>,
    item: &super::ScanQueueItem,
    source_rel: &str,
    span: Span,
    canon: &std::path::Path,
) {
    if !item.is_in_src {
        return;
    }
    let canon_member = match std::fs::canonicalize(&item.member_dir) {
        Ok(canon) => canon,
        Err(_) => item.member_dir.clone(),
    };
    let member_rel = super::display_rel_path(&item.member_dir, &canon_member, canon);
    if is_non_src_member_path(&member_rel) {
        let target_rel = super::display_rel_path(ctx.root, &ctx.canonical_root, canon);
        super::emit_parse_span(
            &mut ctx.findings,
            source_rel,
            span,
            &format!(
                "source file includes or #[path]-loads non-src file `{target_rel}` excluded from mutation testing"
            ),
        );
    } else if canon.extension().and_then(|ext| ext.to_str()) != Some("rs") {
        let target_rel = super::display_rel_path(ctx.root, &ctx.canonical_root, canon);
        super::emit_parse_span(
            &mut ctx.findings,
            source_rel,
            span,
            &format!(
                "source file includes non-`.rs` file `{target_rel}` excluded from diff-scoped mutation testing"
            ),
        );
    }
}

pub(super) fn is_non_src_member_path(member_rel: &str) -> bool {
    let cmp = if cfg!(any(windows, target_os = "macos")) {
        member_rel.to_ascii_lowercase()
    } else {
        member_rel.to_owned()
    };
    cmp == "build.rs"
        || cmp == "target"
        || cmp.starts_with("target/")
        || cmp.starts_with("examples/")
        || cmp.starts_with("benches/")
        || cmp.starts_with("tests/")
        || cmp == "tests.rs"
        || cmp.ends_with("/tests.rs")
        || cmp.contains("/tests/")
}

pub(super) fn resolve_inline_mod_dir(scanner: &mut FileScanner<'_>, node: &syn::ItemMod) -> String {
    let mut pushed_dir = ident_name(&node.ident);
    for attr in &node.attrs {
        let is_cfg_path = matches!(&attr.meta, Meta::List(list) if path_to_string(&list.path) == "cfg_attr" && super::macros::cfg_attr_has_path_meta(&list.tokens));
        if is_cfg_path {
            scanner.emit(
                "SR-S-PARSE",
                attr.bracket_token.span.open(),
                "`#[cfg_attr(..., path = ...)]` on inline `mod` is forbidden",
                "remove conditional `#[path]` from inline module blocks",
            );
        }
        if let Meta::NameValue(nv) = &attr.meta
            && path_to_string(&nv.path) == "path"
            && let syn::Expr::Lit(expr_lit) = &nv.value
            && let Lit::Str(lit_str) = &expr_lit.lit
        {
            pushed_dir = lit_str.value();
        }
    }
    pushed_dir
}

fn append_lit_to_string(lit: &Lit, out: &mut String) -> Result<(), &'static str> {
    match lit {
        Lit::Str(lit_str) => out.push_str(&lit_str.value()),
        Lit::Char(lit_char) => out.push(lit_char.value()),
        Lit::Int(lit_int) => out.push_str(lit_int.base10_digits()),
        Lit::Float(lit_float) => out.push_str(lit_float.base10_digits()),
        Lit::Bool(lit_bool) => out.push_str(if lit_bool.value { "true" } else { "false" }),
        Lit::Byte(_) | Lit::ByteStr(_) | Lit::CStr(_) | Lit::Verbatim(_) | _ => {
            return Err("unsupported literal in #[doc = concat!(...)]");
        }
    }
    Ok(())
}

fn split_top_level_comma(tokens: &TokenStream) -> Vec<TokenStream> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    for tree in tokens.clone() {
        if let TokenTree::Punct(ref punct) = tree
            && punct.as_char() == ','
        {
            chunks.push(current.into_iter().collect());
            current = Vec::new();
            continue;
        }
        current.push(tree);
    }
    if !current.is_empty() {
        chunks.push(current.into_iter().collect());
    }
    chunks
}

fn is_mutants_skip_path(path: &str) -> bool {
    path == "mutants::skip"
        || path.ends_with("::mutants::skip")
        || path == "cargo_mutants::skip"
        || path.ends_with("::cargo_mutants::skip")
}

fn line_has_indented_code(stripped: &str) -> bool {
    let mut indent: usize = 0;
    for ch in stripped.chars() {
        match ch {
            ' ' => indent = indent.saturating_add(1),
            '\t' => {
                let rem = indent % 4;
                let step = 4_usize.saturating_sub(rem);
                indent = indent.saturating_add(step);
            }
            _ => return indent >= 4,
        }
    }
    false
}

fn strip_doc_containers(line: &str) -> &str {
    let mut rest = line;
    loop {
        let trimmed = rest.trim_start();
        if let Some(after_bq) = trimmed.strip_prefix('>') {
            rest = after_bq.strip_prefix(' ').unwrap_or(after_bq);
            continue;
        }
        if let Some(after_star) = trimmed.strip_prefix('*')
            && (after_star.is_empty()
                || after_star.starts_with(' ')
                || after_star.starts_with('\t'))
        {
            rest = after_star.strip_prefix(' ').unwrap_or(after_star);
            continue;
        }
        if let Some(after_bullet) = trimmed.strip_prefix(['-', '+'])
            && (after_bullet.starts_with(' ') || after_bullet.starts_with('\t'))
        {
            rest = after_bullet.strip_prefix(' ').unwrap_or(after_bullet);
            continue;
        }
        let digits_len = trimmed
            .bytes()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits_len > 0
            && let Some(after_digits) = trimmed.get(digits_len..)
            && let Some(after_punct) = after_digits.strip_prefix(['.', ')'])
            && (after_punct.starts_with(' ') || after_punct.starts_with('\t'))
        {
            rest = after_punct.strip_prefix(' ').unwrap_or(after_punct);
            continue;
        }
        return rest;
    }
}

fn token_stream_contains_ident(tokens: &TokenStream, needle: &str) -> bool {
    let mut stack: Vec<TokenTree> = tokens.clone().into_iter().collect();
    while let Some(tree) = stack.pop() {
        match tree {
            TokenTree::Ident(ident) if ident_name(&ident) == needle => return true,
            TokenTree::Group(group) => stack.extend(group.stream()),
            TokenTree::Ident(_) | TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
    false
}
