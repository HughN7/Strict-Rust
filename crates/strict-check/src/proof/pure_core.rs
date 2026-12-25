use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{Attribute, UseTree};
use walkdir::WalkDir;

use crate::config::{AssuranceTier, StrictRustConfig};
use crate::output::Finding;
use crate::scanner::span_pos;

use super::pure_core_manifest::{
    FORBIDDEN_RENAME_NAMESPACES, ManifestScanCtx, PureCoreMember, build_workspace_catalog,
    check_extern_crate_name, check_member_manifest, check_normalized_path,
    collect_non_test_includes, emit_pure_core_alias_error, has_exact_cfg_test, is_test_rs_path,
    item_attrs, matches_forbidden_path,
};
use super::shared::{
    display_rel_path, insert_canon, read_colon_path, resolve_included_file, syn_path_normalized,
};

struct PureCoreSourceState<'a> {
    root: &'a Path,
    member: &'a PureCoreMember,
    visited: BTreeSet<PathBuf>,
    queue: VecDeque<PathBuf>,
    findings: &'a mut Vec<Finding>,
}

struct PureCoreAstVisitor<'a> {
    rel_file: &'a str,
    findings: &'a mut Vec<Finding>,
}

#[must_use]
pub fn check_pure_core(root: &Path, config: &StrictRustConfig) -> Vec<Finding> {
    let tier = config.assurance_tier();
    if tier != Some(AssuranceTier::Critical) && config.proof.core_crates.is_empty() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let ws = build_workspace_catalog(root, &mut findings);
    let core_set: BTreeSet<&str> = config
        .proof
        .core_crates
        .iter()
        .map(String::as_str)
        .collect();

    let mut scanned = BTreeSet::new();
    for crate_name in &config.proof.core_crates {
        if !scanned.insert(crate_name.as_str()) {
            continue;
        }
        let Some(member) = ws.by_name.get(crate_name.as_str()) else {
            if tier != Some(AssuranceTier::Critical) {
                findings.push(
                    Finding::error(
                        "SR-C-PURE-CORE",
                        format!(
                            "`[proof].core_crates` entry `{crate_name}` does not match any workspace member `[package].name`"
                        ),
                        "list only valid workspace member package names in `[proof].core_crates`",
                    )
                    .with_file("strict-rust.toml"),
                );
            }
            continue;
        };
        let mut manifest_ctx = ManifestScanCtx {
            root,
            member,
            core_set: &core_set,
            dir_to_name: &ws.dir_to_name,
            ws_deps: &ws.ws_deps,
            findings: &mut findings,
        };
        check_member_manifest(&mut manifest_ctx);
        check_member_sources(root, member, &mut findings);
    }

    findings
}

fn check_member_sources(root: &Path, member: &PureCoreMember, findings: &mut Vec<Finding>) {
    let mut state = PureCoreSourceState {
        root,
        member,
        visited: BTreeSet::new(),
        queue: VecDeque::new(),
        findings,
    };
    let src_dir = member.dir.join("src");
    if src_dir.is_dir() {
        enqueue_member_src_files(&src_dir, &mut state);
    }
    enqueue_member_build_scripts(&mut state);

    while let Some(path) = state.queue.pop_front() {
        scan_pure_core_rs_file(&mut state, &path);
    }
}

fn enqueue_member_src_files(src_dir: &Path, state: &mut PureCoreSourceState<'_>) {
    let walker = WalkDir::new(src_dir)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != "target"
        })
        .flatten();

    for entry in walker {
        let path = entry.path();
        if !entry.file_type().is_symlink()
            && entry.file_type().is_file()
            && path.extension().and_then(|ext| ext.to_str()) == Some("rs")
            && !is_test_rs_path(&state.member.dir, path)
            && insert_canon(&mut state.visited, path)
        {
            state.queue.push_back(path.to_path_buf());
        }
    }
}

fn enqueue_member_build_scripts(state: &mut PureCoreSourceState<'_>) {
    let build_val = state
        .member
        .manifest
        .get("package")
        .and_then(|pkg| pkg.get("build"));
    let candidate = match build_val {
        Some(toml::Value::Boolean(false)) => return,
        Some(toml::Value::String(rel)) => state.member.dir.join(rel),
        _ => state.member.dir.join("build.rs"),
    };
    if fs::symlink_metadata(&candidate)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
        && insert_canon(&mut state.visited, &candidate)
    {
        state.queue.push_back(candidate);
    }
}

fn scan_pure_core_rs_file(state: &mut PureCoreSourceState<'_>, path: &Path) {
    let rel_file = display_rel_path(state.root, path);
    let source = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            state.findings.push(
                Finding::error(
                    "SR-C-PURE-CORE",
                    format!("could not read pure-core source file `{rel_file}`: {err}"),
                    "ensure all pure-core source files are readable UTF-8",
                )
                .with_file(rel_file),
            );
            return;
        }
    };
    let syntax = match syn::parse_file(&source) {
        Ok(parsed) => parsed,
        Err(err) => {
            let (line, col) = span_pos(err.span());
            state.findings.push(
                Finding::error(
                    "SR-C-PURE-CORE",
                    format!("failed to parse pure-core source file `{rel_file}`: {err}"),
                    "fix the Rust syntax error in the pure-core crate",
                )
                .with_file(rel_file)
                .with_span(line, col),
            );
            return;
        }
    };

    for inc in collect_non_test_includes(&syntax) {
        if let Some(resolved) = resolve_included_file(state.root, path, &inc)
            && insert_canon(&mut state.visited, &resolved)
        {
            state.queue.push_back(resolved);
        }
    }

    let mut visitor = PureCoreAstVisitor {
        rel_file: &rel_file,
        findings: state.findings,
    };
    visitor.visit_file(&syntax);
}

impl<'ast> Visit<'ast> for PureCoreAstVisitor<'_> {
    fn visit_attribute(&mut self, _node: &'ast Attribute) {}

    fn visit_item(&mut self, item: &'ast syn::Item) {
        if has_exact_cfg_test(item_attrs(item)) {
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_exact_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
        if has_exact_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_impl_item_const(self, node);
    }

    fn visit_impl_item_type(&mut self, node: &'ast syn::ImplItemType) {
        if has_exact_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_impl_item_type(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if has_exact_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_trait_item_fn(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if has_exact_cfg_test(&node.attrs) {
            return;
        }
        check_use_tree_iter(self.rel_file, &node.tree, self.findings);
        visit::visit_item_use(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if has_exact_cfg_test(&node.attrs) {
            return;
        }
        check_extern_crate_name(
            self.rel_file,
            &node.ident.to_string(),
            node.ident.span(),
            self.findings,
        );
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let joined = syn_path_normalized(node);
        let span = node
            .segments
            .first()
            .map_or_else(Span::call_site, |seg| seg.ident.span());
        check_normalized_path(self.rel_file, &joined, span, self.findings);
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        scan_macro_tokens(self.rel_file, &node.tokens, self.findings);
        visit::visit_macro(self, node);
    }
}

type UseSegment = (String, Span);
type UseStackItem<'a> = (&'a UseTree, Vec<UseSegment>);

struct UseTreeWalkCtx<'a> {
    rel_file: &'a str,
    stack: Vec<UseStackItem<'a>>,
    findings: &'a mut Vec<Finding>,
}

fn check_use_tree_iter(rel_file: &str, root_tree: &UseTree, findings: &mut Vec<Finding>) {
    let mut ctx = UseTreeWalkCtx {
        rel_file,
        stack: vec![(root_tree, Vec::new())],
        findings,
    };
    while let Some((tree, prefix)) = ctx.stack.pop() {
        step_use_tree_item(&mut ctx, tree, prefix);
    }
}

fn step_use_tree_item<'a>(
    ctx: &mut UseTreeWalkCtx<'a>,
    tree: &'a UseTree,
    mut prefix: Vec<UseSegment>,
) {
    match tree {
        UseTree::Path(path_node) => {
            prefix.push((path_node.ident.to_string(), path_node.ident.span()));
            ctx.stack.push((&path_node.tree, prefix));
        }
        UseTree::Group(group) => {
            for item in &group.items {
                ctx.stack.push((item, prefix.clone()));
            }
        }
        UseTree::Name(name_node) => {
            prefix.push((name_node.ident.to_string(), name_node.ident.span()));
            check_use_segments_with_span(ctx.rel_file, &prefix, None, ctx.findings);
        }
        UseTree::Rename(rename_node) => {
            if rename_node.ident != "self" || prefix.is_empty() {
                prefix.push((rename_node.ident.to_string(), rename_node.ident.span()));
            }
            check_use_rename_segments(
                ctx.rel_file,
                &prefix,
                rename_node.ident.span(),
                ctx.findings,
            );
        }
        UseTree::Glob(glob_node) => {
            check_use_segments_with_span(
                ctx.rel_file,
                &prefix,
                Some(glob_node.star_token.span),
                ctx.findings,
            );
        }
    }
}

fn check_use_rename_segments(
    rel_file: &str,
    segments: &[(String, Span)],
    fallback_span: Span,
    findings: &mut Vec<Finding>,
) {
    let span = segments
        .first()
        .map_or(fallback_span, |(_, first_span)| *first_span);
    let joined = segments
        .iter()
        .map(|(seg, _)| seg.as_str())
        .collect::<Vec<_>>()
        .join("::");
    if matches_forbidden_path(&joined).is_some() {
        check_normalized_path(rel_file, &joined, span, findings);
    } else if FORBIDDEN_RENAME_NAMESPACES.contains(&joined.as_str()) {
        emit_pure_core_alias_error(rel_file, span, &joined, findings);
    }
}

fn check_use_segments_with_span(
    rel_file: &str,
    segments: &[(String, Span)],
    fallback_span: Option<Span>,
    findings: &mut Vec<Finding>,
) {
    let span = segments
        .first()
        .map(|(_, first_span)| *first_span)
        .or(fallback_span)
        .unwrap_or_else(Span::call_site);
    let joined = segments
        .iter()
        .map(|(seg, _)| seg.as_str())
        .collect::<Vec<_>>()
        .join("::");
    check_normalized_path(rel_file, &joined, span, findings);
}

struct MacroChunkCtx<'a> {
    rel_file: &'a str,
    stack: Vec<(TokenStream, Vec<String>)>,
    findings: &'a mut Vec<Finding>,
}

fn scan_macro_tokens(rel_file: &str, root_stream: &TokenStream, findings: &mut Vec<Finding>) {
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
    let (
        Some(TokenTree::Ident(ext_kw)),
        Some(TokenTree::Ident(crate_kw)),
        Some(TokenTree::Ident(crate_ident)),
    ) = (
        trees.get(pos),
        trees.get(pos.saturating_add(1)),
        trees.get(pos.saturating_add(2)),
    )
    else {
        return None;
    };
    if ext_kw != "extern" || crate_kw != "crate" {
        return None;
    }
    check_extern_crate_name(
        ctx.rel_file,
        &crate_ident.to_string(),
        crate_ident.span(),
        ctx.findings,
    );
    Some(pos.saturating_add(3))
}

fn try_scan_macro_path(
    ctx: &mut MacroChunkCtx<'_>,
    trees: &[TokenTree],
    pos: usize,
    prefix: &[String],
) -> Option<usize> {
    if !matches!(trees.get(pos), Some(TokenTree::Ident(_))) {
        return None;
    }
    let (mut segs, span, next_pos) = read_colon_path(trees, pos)?;
    let mut full = prefix.to_vec();
    if segs.as_slice() != ["self"] || full.is_empty() {
        full.append(&mut segs);
    }
    let joined = full.join("::");
    if matches_forbidden_path(&joined).is_some() {
        check_normalized_path(ctx.rel_file, &joined, span, ctx.findings);
    } else if FORBIDDEN_RENAME_NAMESPACES.contains(&joined.as_str())
        && is_followed_by_as_ident(trees, next_pos)
    {
        emit_pure_core_alias_error(ctx.rel_file, span, &joined, ctx.findings);
    }
    if let Some(group_stream) = trailing_brace_group(trees, next_pos) {
        ctx.stack.push((group_stream, full));
        return Some(next_pos.saturating_add(3));
    }
    Some(next_pos)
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
