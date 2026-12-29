use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{Span, TokenStream, TokenTree};
use syn::{Attribute, Expr, Lit, Meta, Token};

use crate::config::normalize_rel_path;
use crate::output::Finding;
use crate::scanner::span_pos;

#[derive(Debug, Clone)]
pub(super) struct IncludeRef {
    pub mod_subdir: PathBuf,
    pub rel_path: PathBuf,
    pub alt_rel_path: Option<PathBuf>,
    pub is_mod_path: bool,
}

struct ResolveRelReq<'a> {
    root: &'a Path,
    source_path: &'a Path,
    mod_subdir: &'a Path,
    rel_path: &'a Path,
    is_mod_path: bool,
}

pub(super) fn resolve_included_file(
    root: &Path,
    source_path: &Path,
    inc: &IncludeRef,
) -> Option<PathBuf> {
    let req = ResolveRelReq {
        root,
        source_path,
        mod_subdir: &inc.mod_subdir,
        rel_path: &inc.rel_path,
        is_mod_path: inc.is_mod_path,
    };
    if let Some(found) = try_resolve_rel(&req) {
        return Some(found);
    }
    let alt = inc.alt_rel_path.as_ref()?;
    let alt_req = ResolveRelReq {
        root,
        source_path,
        mod_subdir: &inc.mod_subdir,
        rel_path: alt,
        is_mod_path: inc.is_mod_path,
    };
    try_resolve_rel(&alt_req)
}

fn try_resolve_rel(req: &ResolveRelReq<'_>) -> Option<PathBuf> {
    let parent = req.source_path.parent()?;
    let base = if req.mod_subdir.as_os_str().is_empty() {
        parent.to_path_buf()
    } else {
        parent.join(req.mod_subdir)
    };
    let direct = base.join(req.rel_path);
    let candidate = if !req.is_mod_path || direct.exists() {
        direct
    } else if req.mod_subdir.as_os_str().is_empty()
        && let Some(stem) = req.source_path.file_stem().and_then(|name| name.to_str())
        && !matches!(stem, "lib" | "main" | "mod")
        && parent.join(stem).join(req.rel_path).exists()
    {
        parent.join(stem).join(req.rel_path)
    } else {
        direct
    };

    if fs::symlink_metadata(&candidate).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return None;
    }
    let canon_root = fs::canonicalize(req.root).ok()?;
    let canon_cand = fs::canonicalize(&candidate).ok()?;
    if !canon_cand.is_file() {
        return None;
    }
    let norm_root = normalize_cmp_path(&canon_root);
    let norm_cand = normalize_cmp_path(&canon_cand);
    let trimmed = norm_root.trim_end_matches('/');
    if norm_cand == trimmed || norm_cand.starts_with(&format!("{trimmed}/")) {
        Some(canon_cand)
    } else {
        None
    }
}

pub(crate) fn display_rel_path(root: &Path, path: &Path) -> String {
    if let Some(rel) = normalize_rel_path(root, path) {
        return rel;
    }
    if let Ok(canon_root) = fs::canonicalize(root) {
        if let Some(rel) = normalize_rel_path(&canon_root, path) {
            return rel;
        }
        if let Some(rel) = strip_normalized_root_prefix(&canon_root, path) {
            return rel;
        }
    }
    path.to_string_lossy().replace('\\', "/")
}

fn strip_normalized_root_prefix(canon_root: &Path, path: &Path) -> Option<String> {
    let norm_root = normalize_cmp_path(canon_root);
    let norm_path = normalize_cmp_path(path);
    let prefix = format!("{}/", norm_root.trim_end_matches('/'));
    if !norm_path.starts_with(&prefix) {
        return None;
    }
    let raw = path.to_string_lossy();
    let stripped = if cfg!(windows) {
        raw.strip_prefix("\\\\?\\").unwrap_or(&raw)
    } else {
        &raw
    };
    let slashes = stripped.replace('\\', "/");
    slashes.get(prefix.len()..).map(str::to_owned)
}

pub(super) fn cfg_tokens_forbid_proof_skip(root_tokens: &TokenStream) -> bool {
    let mut stack = vec![(root_tokens.clone(), false)];
    while let Some((stream, under_not)) = stack.pop() {
        let trees: Vec<TokenTree> = stream.into_iter().collect();
        if cfg_trees_have_forbidden(&trees, under_not, &mut stack) {
            return true;
        }
    }
    false
}

fn cfg_trees_have_forbidden(
    trees: &[TokenTree],
    under_not: bool,
    stack: &mut Vec<(TokenStream, bool)>,
) -> bool {
    let mut pos: usize = 0;
    while let Some(tree) = trees.get(pos) {
        if let TokenTree::Group(group) = tree {
            stack.push((group.stream(), under_not));
            pos = pos.saturating_add(1);
            continue;
        }
        let TokenTree::Ident(ident) = tree else {
            pos = pos.saturating_add(1);
            continue;
        };
        let name = ident_unraw(ident);
        if under_not && (name == "kani" || name == "verus_keep_ghost") {
            return true;
        }
        if let Some(TokenTree::Group(group)) = trees.get(pos.saturating_add(1))
            && matches!(name.as_str(), "not" | "all" | "any")
        {
            stack.push((group.stream(), under_not || name == "not"));
            pos = pos.saturating_add(2);
            continue;
        }
        pos = pos.saturating_add(1);
    }
    false
}

pub(super) fn extract_attr_mod_paths(attrs: &[Attribute]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut pending: Vec<Meta> = attrs.iter().rev().map(|attr| attr.meta.clone()).collect();
    while let Some(meta) = pending.pop() {
        step_attr_mod_meta(meta, &mut pending, &mut out);
    }
    out
}

fn step_attr_mod_meta(meta: Meta, pending: &mut Vec<Meta>, out: &mut Vec<PathBuf>) {
    if let Meta::NameValue(nv) = meta {
        if syn_path_normalized(&nv.path) == "path"
            && let Expr::Lit(expr_lit) = &nv.value
            && let Lit::Str(lit_str) = &expr_lit.lit
        {
            out.push(PathBuf::from(lit_str.value()));
        }
        return;
    }
    let Meta::List(list) = meta else {
        return;
    };
    if syn_path_normalized(&list.path) != "cfg_attr" {
        return;
    }
    if let Ok(items) = syn::parse::Parser::parse2(
        syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated,
        list.tokens,
    ) {
        let tail: Vec<Meta> = items.into_iter().skip(1).collect();
        pending.extend(tail.into_iter().rev());
    }
}

pub(super) fn normalize_cmp_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let without_verbatim = if cfg!(windows) {
        raw.strip_prefix("\\\\?\\").unwrap_or(&raw)
    } else {
        &raw
    };
    let slashes = without_verbatim.replace('\\', "/");
    if cfg!(windows) {
        slashes.to_ascii_lowercase()
    } else {
        slashes
    }
}

pub(super) fn insert_canon(visited: &mut BTreeSet<PathBuf>, path: &Path) -> bool {
    if let Ok(canon) = fs::canonicalize(path) {
        visited.insert(canon)
    } else {
        visited.insert(path.to_path_buf())
    }
}

pub(super) fn expr_structurally_equal(left_root: &Expr, right_root: &Expr) -> bool {
    let mut stack = vec![(left_root, right_root)];
    while let Some((left, right)) = stack.pop() {
        if !step_expr_pair(left, right, &mut stack) {
            return false;
        }
    }
    true
}

fn step_expr_pair<'a>(
    left: &'a Expr,
    right: &'a Expr,
    stack: &mut Vec<(&'a Expr, &'a Expr)>,
) -> bool {
    match (unwrap_expr_wrappers(left), unwrap_expr_wrappers(right)) {
        (Expr::Path(l_path), Expr::Path(r_path)) => {
            l_path.qself.is_none()
                && r_path.qself.is_none()
                && l_path.path.leading_colon.is_some() == r_path.path.leading_colon.is_some()
                && syn_path_normalized(&l_path.path) == syn_path_normalized(&r_path.path)
        }
        (Expr::Lit(l_lit), Expr::Lit(r_lit)) => lit_structurally_equal(&l_lit.lit, &r_lit.lit),
        (Expr::Unary(l_un), Expr::Unary(r_un))
            if std::mem::discriminant(&l_un.op) == std::mem::discriminant(&r_un.op) =>
        {
            stack.push((&l_un.expr, &r_un.expr));
            true
        }
        (Expr::Binary(l_bin), Expr::Binary(r_bin))
            if std::mem::discriminant(&l_bin.op) == std::mem::discriminant(&r_bin.op) =>
        {
            stack.push((&l_bin.left, &r_bin.left));
            stack.push((&l_bin.right, &r_bin.right));
            true
        }
        (Expr::Field(l_fld), Expr::Field(r_fld))
            if member_equal(&l_fld.member, &r_fld.member) =>
        {
            stack.push((&l_fld.base, &r_fld.base));
            true
        }
        (Expr::Index(l_idx), Expr::Index(r_idx)) => {
            stack.push((&l_idx.expr, &r_idx.expr));
            stack.push((&l_idx.index, &r_idx.index));
            true
        }
        (Expr::Reference(l_ref), Expr::Reference(r_ref))
            if l_ref.mutability.is_some() == r_ref.mutability.is_some() =>
        {
            stack.push((&l_ref.expr, &r_ref.expr));
            true
        }
        _ => false,
    }
}

pub(super) fn syn_path_normalized(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|seg| ident_unraw(&seg.ident))
        .collect::<Vec<_>>()
        .join("::")
}

fn lit_structurally_equal(left: &Lit, right: &Lit) -> bool {
    match (left, right) {
        (Lit::Bool(l_val), Lit::Bool(r_val)) => l_val.value == r_val.value,
        (Lit::Int(l_val), Lit::Int(r_val)) => l_val.base10_digits() == r_val.base10_digits(),
        (Lit::Float(l_val), Lit::Float(r_val)) => l_val.base10_digits() == r_val.base10_digits(),
        (Lit::Char(l_val), Lit::Char(r_val)) => l_val.value() == r_val.value(),
        (Lit::Str(l_val), Lit::Str(r_val)) => l_val.value() == r_val.value(),
        _ => false,
    }
}

fn member_equal(left: &syn::Member, right: &syn::Member) -> bool {
    match (left, right) {
        (syn::Member::Named(l_name), syn::Member::Named(r_name)) => l_name == r_name,
        (syn::Member::Unnamed(l_idx), syn::Member::Unnamed(r_idx)) => l_idx.index == r_idx.index,
        _ => false,
    }
}

pub(super) fn unwrap_expr_wrappers(mut expr: &Expr) -> &Expr {
    loop {
        if let Expr::Paren(inner) = expr {
            expr = &inner.expr;
        } else if let Expr::Group(inner) = expr {
            expr = &inner.expr;
        } else {
            return expr;
        }
    }
}

pub(super) fn scan_attr_tokens_fallback(
    rel_file: &str,
    root_stream: &TokenStream,
    findings: &mut Vec<Finding>,
) {
    let mut ctx = AttrFallbackCtx {
        rel_file,
        stack: vec![root_stream.clone()],
        findings,
    };
    while let Some(stream) = ctx.stack.pop() {
        let trees: Vec<TokenTree> = stream.into_iter().collect();
        let mut pos: usize = 0;
        while let Some(tree) = trees.get(pos) {
            pos = step_attr_fallback_token(&mut ctx, &trees, pos, tree);
        }
    }
}

struct AttrFallbackCtx<'a> {
    rel_file: &'a str,
    stack: Vec<TokenStream>,
    findings: &'a mut Vec<Finding>,
}

fn step_attr_fallback_token(
    ctx: &mut AttrFallbackCtx<'_>,
    trees: &[TokenTree],
    pos: usize,
    tree: &TokenTree,
) -> usize {
    if matches!(tree, TokenTree::Ident(_))
        && let Some((segments, span, next_pos)) = read_colon_path(trees, pos)
    {
        let joined = segments.join("::");
        if is_forbidden_cheat_attr(&joined) {
            emit_cheat(
                ctx.findings,
                ctx.rel_file,
                span,
                format!("proof-cheat attribute `#[{joined}]` is forbidden"),
            );
        }
        return next_pos;
    }
    if let TokenTree::Group(group) = tree {
        ctx.stack.push(group.stream());
    }
    pos.saturating_add(1)
}

pub(super) fn token_stream_has_ident_pub(
    root: &proc_macro2::TokenStream,
    needles: &[&str],
) -> bool {
    let mut stack = vec![root.clone()];
    while let Some(stream) = stack.pop() {
        if stream_chunk_has_ident(stream, needles, &mut stack) {
            return true;
        }
    }
    false
}

fn stream_chunk_has_ident(
    stream: proc_macro2::TokenStream,
    needles: &[&str],
    stack: &mut Vec<proc_macro2::TokenStream>,
) -> bool {
    for tree in stream {
        match tree {
            proc_macro2::TokenTree::Ident(ident)
                if needles.contains(&ident_unraw(&ident).as_str()) =>
            {
                return true;
            }
            proc_macro2::TokenTree::Group(group) => stack.push(group.stream()),
            proc_macro2::TokenTree::Ident(_)
            | proc_macro2::TokenTree::Punct(_)
            | proc_macro2::TokenTree::Literal(_) => {}
        }
    }
    false
}

pub(super) fn read_colon_path(
    trees: &[TokenTree],
    start: usize,
) -> Option<(Vec<String>, Span, usize)> {
    let TokenTree::Ident(first) = trees.get(start)? else {
        return None;
    };
    let span = first.span();
    let mut segments = vec![ident_unraw(first)];
    let mut pos = start.saturating_add(1);
    while let (Some(TokenTree::Punct(p1)), Some(TokenTree::Punct(p2)), Some(TokenTree::Ident(next))) = (
        trees.get(pos),
        trees.get(pos.saturating_add(1)),
        trees.get(pos.saturating_add(2)),
    ) {
        if p1.as_char() != ':' || p2.as_char() != ':' {
            break;
        }
        segments.push(ident_unraw(next));
        pos = pos.saturating_add(3);
    }
    Some((segments, span, pos))
}

pub(super) fn ident_unraw(ident: &proc_macro2::Ident) -> String {
    let raw = ident.to_string();
    match raw.strip_prefix("r#") {
        Some(stripped) => stripped.to_owned(),
        None => raw,
    }
}

pub(super) fn is_forbidden_cheat_attr(normalized: &str) -> bool {
    const EXACT_OR_SUFFIX: &[&str] = &[
        "external_body",
        "external_fn_specification",
        "external_type_specification",
        "external_trait_specification",
        "external_trait_extension",
        "axiom",
        "exec_allows_no_decreases_clause",
        "allow_in_spec",
    ];
    if EXACT_OR_SUFFIX.iter().any(|name| {
        normalized == *name || normalized.ends_with(&format!("::{name}"))
    }) {
        return true;
    }
    normalized == "verifier::external"
        || normalized.ends_with("::verifier::external")
        || normalized == "vstd::external"
        || normalized.ends_with("::vstd::external")
        || normalized == "kani::stub"
        || normalized.ends_with("::kani::stub")
        || normalized == "kani::stub_verified"
        || normalized.ends_with("::kani::stub_verified")
        || normalized == "kani::should_panic"
        || normalized.ends_with("::kani::should_panic")
        || normalized == "kani::unwind"
        || normalized.ends_with("::kani::unwind")
}

pub(super) fn emit_cheat(
    findings: &mut Vec<Finding>,
    rel_file: &str,
    span: Span,
    message: impl Into<String>,
) {
    let (line, col) = span_pos(span);
    findings.push(
        Finding::error(
            "SR-C-PROOF-CHEAT",
            message,
            "remove proof-cheat escapes and constrain only symbolic `kani::any()` inputs inside `#[kani::proof]` / `#[cfg(kani)]`",
        )
        .with_file(rel_file.to_owned())
        .with_span(line, col),
    );
}
