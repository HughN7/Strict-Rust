use std::path::PathBuf;

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use syn::visit::{self, Visit};

use crate::output::Finding;
use crate::scanner::span_pos;

use super::pure_core_manifest::{
    FORBIDDEN_IO_MACROS, FORBIDDEN_RENAME_NAMESPACES, check_extern_crate_name,
    check_normalized_path, emit_pure_core_alias_error, has_exact_cfg_test, item_attrs,
    matches_forbidden_path,
};
use super::shared::{IncludeRef, extract_attr_mod_paths, ident_unraw, read_colon_path};

pub(super) fn collect_non_test_includes(syntax: &syn::File) -> Vec<IncludeRef> {
    struct Collector {
        mod_dir_stack: Vec<PathBuf>,
        targets: Vec<IncludeRef>,
    }

    impl<'ast> Visit<'ast> for Collector {
        fn visit_item(&mut self, item: &'ast syn::Item) {
            if has_exact_cfg_test(item_attrs(item)) {
                return;
            }
            visit::visit_item(self, item);
        }

        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if has_exact_cfg_test(&node.attrs) {
                return;
            }
            push_mod_include_refs(node, &self.mod_dir_stack, &mut self.targets);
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

fn push_mod_include_refs(
    node: &syn::ItemMod,
    mod_dir_stack: &[PathBuf],
    targets: &mut Vec<IncludeRef>,
) {
    let mod_subdir = current_mod_subdir(mod_dir_stack);
    let mod_paths = extract_attr_mod_paths(&node.attrs);
    if !mod_paths.is_empty() {
        for rel_path in mod_paths {
            targets.push(IncludeRef {
                mod_subdir: mod_subdir.clone(),
                rel_path,
                alt_rel_path: None,
                is_mod_path: true,
            });
        }
    } else if node.content.is_none() {
        let mod_name = ident_unraw(&node.ident);
        targets.push(IncludeRef {
            mod_subdir,
            rel_path: PathBuf::from(format!("{mod_name}.rs")),
            alt_rel_path: Some(PathBuf::from(format!("{mod_name}/mod.rs"))),
            is_mod_path: true,
        });
    }
}

fn current_mod_subdir(stack: &[PathBuf]) -> PathBuf {
    let mut out = PathBuf::new();
    for seg in stack {
        out.push(seg);
    }
    out
}

struct MacroChunkCtx<'a> {
    rel_file: &'a str,
    stack: Vec<(TokenStream, Vec<String>)>,
    findings: &'a mut Vec<Finding>,
}

pub(super) fn scan_macro_tokens(
    rel_file: &str,
    root_stream: &TokenStream,
    findings: &mut Vec<Finding>,
) {
    let mut ctx = MacroChunkCtx {
        rel_file,
        stack: vec![(root_stream.clone(), Vec::new())],
        findings,
    };
    while let Some((stream, prefix)) = ctx.stack.pop() {
        scan_macro_stream_chunk(&mut ctx, &stream, &prefix);
    }
}

fn scan_macro_stream_chunk(
    ctx: &mut MacroChunkCtx<'_>,
    stream: &TokenStream,
    prefix: &[String],
) {
    let trees: Vec<TokenTree> = stream.clone().into_iter().collect();
    let mut pos: usize = 0;
    while let Some(tree) = trees.get(pos) {
        if let Some(next_pos) = try_scan_macro_extern_crate(ctx, &trees, pos) {
            pos = next_pos;
            continue;
        }
        if let Some(next_pos) = try_scan_macro_path(ctx, &trees, pos, prefix) {
            pos = next_pos;
            continue;
        }
        if let TokenTree::Group(group) = tree {
            ctx.stack.push((group.stream(), Vec::new()));
        }
        pos = pos.saturating_add(1);
    }
}

fn try_scan_macro_extern_crate(
    ctx: &mut MacroChunkCtx<'_>,
    trees: &[TokenTree],
    pos: usize,
) -> Option<usize> {
    let (Some(TokenTree::Ident(ext_kw)), Some(TokenTree::Ident(crate_kw)), Some(third)) = (
        trees.get(pos),
        trees.get(pos.saturating_add(1)),
        trees.get(pos.saturating_add(2)),
    ) else {
        return None;
    };
    if ident_unraw(ext_kw) != "extern" || ident_unraw(crate_kw) != "crate" {
        return None;
    }
    match third {
        TokenTree::Ident(crate_ident) => {
            check_extern_crate_name(
                ctx.rel_file,
                &ident_unraw(crate_ident),
                crate_ident.span(),
                ctx.findings,
            );
            Some(pos.saturating_add(3))
        }
        TokenTree::Punct(dollar) if dollar.as_char() == '$' => {
            emit_pure_core_alias_error(ctx.rel_file, dollar.span(), "$crate_var", ctx.findings);
            Some(pos.saturating_add(3))
        }
        TokenTree::Group(_) | TokenTree::Punct(_) | TokenTree::Literal(_) => None,
    }
}

fn try_scan_macro_path(
    ctx: &mut MacroChunkCtx<'_>,
    trees: &[TokenTree],
    pos: usize,
    prefix: &[String],
) -> Option<usize> {
    if matches!(trees.get(pos), Some(TokenTree::Punct(dollar)) if dollar.as_char() == '$')
        && let Some(TokenTree::Ident(var_ident)) = trees.get(pos.saturating_add(1))
        && ident_unraw(var_ident) != "crate"
        && matches!(trees.get(pos.saturating_add(2)), Some(TokenTree::Punct(p1)) if p1.as_char() == ':')
        && matches!(trees.get(pos.saturating_add(3)), Some(TokenTree::Punct(p2)) if p2.as_char() == ':')
    {
        emit_pure_core_alias_error(
            ctx.rel_file,
            var_ident.span(),
            &format!("${}::...", ident_unraw(var_ident)),
            ctx.findings,
        );
        return Some(pos.saturating_add(4));
    }
    if !matches!(trees.get(pos), Some(TokenTree::Ident(_))) {
        return None;
    }
    let (mut segs, span, next_pos) = read_colon_path(trees, pos)?;
    let mut full = prefix.to_vec();
    if segs.as_slice() != ["self"] || full.is_empty() {
        full.append(&mut segs);
    }
    let joined = full.join("::");
    let last_seg = full.last().map_or("", String::as_str);
    if matches_forbidden_path(&joined).is_some() {
        check_normalized_path(ctx.rel_file, &joined, span, ctx.findings);
    } else if FORBIDDEN_RENAME_NAMESPACES.contains(&joined.as_str())
        && (is_followed_by_as_ident(trees, next_pos)
            || is_followed_by_dollar_splice(trees, next_pos)
            || is_followed_by_glob(trees, next_pos)
            || is_isolated_macro_arg(trees, pos, next_pos))
    {
        emit_pure_core_alias_error(ctx.rel_file, span, &joined, ctx.findings);
    }
    check_macro_io_or_directive(ctx, &joined, span, trees, next_pos);
    if is_isolated_macro_arg(trees, pos, next_pos)
        && (last_seg == "include" || FORBIDDEN_IO_MACROS.contains(&last_seg))
    {
        let (line, col) = span_pos(span);
        ctx.findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                format!("passing forbidden I/O/embed macro `{joined}` as macro argument in pure-core crate"),
                "remove stdio/env/embed macro indirection from pure-core crates",
            )
            .with_file(ctx.rel_file.to_owned())
            .with_span(line, col),
        );
    }
    if let Some(group_stream) = trailing_brace_group(trees, next_pos) {
        ctx.stack.push((group_stream, full));
        return Some(next_pos.saturating_add(3));
    }
    Some(next_pos)
}

fn check_macro_io_or_directive(
    ctx: &mut MacroChunkCtx<'_>,
    joined: &str,
    span: Span,
    trees: &[TokenTree],
    next_pos: usize,
) {
    let last_seg = joined.rsplit("::").next().unwrap_or(joined);
    if FORBIDDEN_IO_MACROS.contains(&last_seg)
        && matches!(trees.get(next_pos), Some(TokenTree::Punct(bang)) if bang.as_char() == '!')
    {
        let (line, col) = span_pos(span);
        ctx.findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                format!("forbidden I/O or file-embedding macro `{joined}!` inside macro in pure-core crate"),
                "remove stdio/embed macros from pure-core crates",
            )
            .with_file(ctx.rel_file.to_owned())
            .with_span(line, col),
        );
    }
    let is_include_call = last_seg == "include"
        && matches!(trees.get(next_pos), Some(TokenTree::Punct(bang)) if bang.as_char() == '!');
    let is_path_assign = joined == "path"
        && matches!(trees.get(next_pos), Some(TokenTree::Punct(eq)) if eq.as_char() == '=');
    if is_include_call || is_path_assign {
        let (line, col) = span_pos(span);
        ctx.findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                format!("macro-generated `{joined}` directive is forbidden in pure-core crate"),
                "declare modules and includes directly at top level without macros",
            )
            .with_file(ctx.rel_file.to_owned())
            .with_span(line, col),
        );
    }
    if joined == "mod"
        && matches!(trees.get(next_pos), Some(TokenTree::Ident(_)))
        && matches!(trees.get(next_pos.saturating_add(1)), Some(TokenTree::Punct(semi)) if semi.as_char() == ';')
    {
        let (line, col) = span_pos(span);
        ctx.findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                "macro-generated external `mod <name>;` declaration is forbidden in pure-core crate",
                "declare modules directly at top level without macros",
            )
            .with_file(ctx.rel_file.to_owned())
            .with_span(line, col),
        );
    }
}

fn is_followed_by_glob(trees: &[TokenTree], pos: usize) -> bool {
    let colon_colon = matches!(
        (trees.get(pos), trees.get(pos.saturating_add(1))),
        (Some(TokenTree::Punct(p1)), Some(TokenTree::Punct(p2)))
            if p1.as_char() == ':' && p2.as_char() == ':'
    );
    if !colon_colon {
        return false;
    }
    match trees.get(pos.saturating_add(2)) {
        Some(TokenTree::Punct(star)) if star.as_char() == '*' => true,
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => group
            .stream()
            .into_iter()
            .any(|tree| matches!(tree, TokenTree::Punct(star) if star.as_char() == '*')),
        _ => false,
    }
}

pub(super) fn is_isolated_macro_arg(trees: &[TokenTree], start: usize, end: usize) -> bool {
    let left_ok = match start.checked_sub(1).and_then(|idx| trees.get(idx)) {
        None => true,
        Some(TokenTree::Punct(punct)) if punct.as_char() == '.' => false,
        Some(TokenTree::Punct(punct)) if punct.as_char() == ':' => {
            let is_path_cont = start >= 3
                && matches!(
                    trees.get(start.saturating_sub(2)),
                    Some(TokenTree::Punct(prev)) if prev.as_char() == ':'
                )
                && matches!(
                    trees.get(start.saturating_sub(3)),
                    Some(TokenTree::Ident(_) | TokenTree::Group(_))
                );
            !is_path_cont
        }
        Some(TokenTree::Punct(_)) => true,
        Some(TokenTree::Ident(kw)) => !matches!(
            kw.to_string().as_str(),
            "fn" | "let"
                | "struct"
                | "enum"
                | "mod"
                | "const"
                | "static"
                | "type"
                | "trait"
        ),
        Some(TokenTree::Group(_) | TokenTree::Literal(_)) => true,
    };
    let right_ok = match trees.get(end) {
        None => true,
        Some(TokenTree::Punct(punct)) if punct.as_char() == ':' => {
            matches!(trees.get(end.saturating_add(1)), Some(TokenTree::Punct(next_punct)) if next_punct.as_char() == ':')
        }
        Some(
            TokenTree::Punct(_)
            | TokenTree::Group(_)
            | TokenTree::Ident(_)
            | TokenTree::Literal(_),
        ) => true,
    };
    left_ok && right_ok
}

fn is_followed_by_dollar_splice(trees: &[TokenTree], pos: usize) -> bool {
    matches!(
        (
            trees.get(pos),
            trees.get(pos.saturating_add(1)),
            trees.get(pos.saturating_add(2)),
        ),
        (
            Some(TokenTree::Punct(p1)),
            Some(TokenTree::Punct(p2)),
            Some(TokenTree::Punct(dollar)),
        ) if p1.as_char() == ':' && p2.as_char() == ':' && dollar.as_char() == '$'
    )
}

fn is_followed_by_as_ident(trees: &[TokenTree], pos: usize) -> bool {
    matches!(
        (trees.get(pos), trees.get(pos.saturating_add(1))),
        (Some(TokenTree::Ident(kw)), Some(TokenTree::Ident(_))) if kw == "as"
    )
}

fn trailing_brace_group(trees: &[TokenTree], pos: usize) -> Option<TokenStream> {
    let (
        Some(TokenTree::Punct(p1)),
        Some(TokenTree::Punct(p2)),
        Some(TokenTree::Group(group)),
    ) = (
        trees.get(pos),
        trees.get(pos.saturating_add(1)),
        trees.get(pos.saturating_add(2)),
    )
    else {
        return None;
    };
    if p1.as_char() == ':' && p2.as_char() == ':' && group.delimiter() == Delimiter::Brace {
        Some(group.stream())
    } else {
        None
    }
}
