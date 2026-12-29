use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::Span;
use syn::visit::{self, Visit};
use syn::{Attribute, UseTree};

use crate::config::{AssuranceTier, StrictRustConfig};
use crate::output::Finding;
use crate::scanner::span_pos;

use super::pure_core_macros::{collect_non_test_includes, scan_macro_tokens};
use super::pure_core_manifest::{
    FORBIDDEN_IO_MACROS, FORBIDDEN_RENAME_NAMESPACES, ManifestScanCtx, PureCoreMember,
    build_workspace_catalog, check_extern_crate_name, check_member_manifest, check_normalized_path,
    emit_pure_core_alias_error, has_exact_cfg_test, item_attrs, matches_forbidden_path,
};
use super::shared::{
    display_rel_path, ident_unraw, insert_canon, resolve_included_file, syn_path_normalized,
};

struct PureCoreSourceState<'a> {
    root: &'a Path,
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
    super::pure_core_deps::check_root_patch_overrides(root, &mut findings);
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
        visited: BTreeSet::new(),
        queue: VecDeque::new(),
        findings,
    };
    super::pure_core_deps::enqueue_member_src_files(member, &mut state.visited, &mut state.queue);
    super::pure_core_deps::enqueue_manifest_targets(member, &mut state.visited, &mut state.queue);
    super::pure_core_deps::enqueue_member_build_scripts(
        member,
        &mut state.visited,
        &mut state.queue,
    );

    while let Some(path) = state.queue.pop_front() {
        scan_pure_core_rs_file(&mut state, &path);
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
        enqueue_resolved_include(state, path, &rel_file, &inc);
    }

    let mut visitor = PureCoreAstVisitor {
        rel_file: &rel_file,
        findings: state.findings,
    };
    visitor.visit_file(&syntax);
}

fn enqueue_resolved_include(
    state: &mut PureCoreSourceState<'_>,
    source_path: &Path,
    rel_file: &str,
    inc: &super::shared::IncludeRef,
) {
    let Some(resolved) = resolve_included_file(state.root, source_path, inc) else {
        state.findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                format!(
                    "unresolved non-test module or include target `{}` in pure-core crate",
                    inc.rel_path.display()
                ),
                "ensure every non-`#[cfg(test)]` `mod`/`#[path]`/`include!` target exists inside the workspace",
            )
            .with_file(rel_file.to_owned()),
        );
        return;
    };
    if insert_canon(&mut state.visited, &resolved) {
        state.queue.push_back(resolved);
    }
}

impl<'ast> Visit<'ast> for PureCoreAstVisitor<'_> {
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        if let syn::Meta::List(list) = &node.meta {
            let attr_path = syn_path_normalized(&list.path);
            if attr_path == "cfg_attr" {
                scan_cfg_attr_list(self, list);
                return;
            }
            let is_cfg_test =
                attr_path == "cfg" && has_exact_cfg_test(std::slice::from_ref(node));
            if !is_cfg_test {
                scan_macro_tokens(self.rel_file, &list.tokens, self.findings);
            }
        } else if let syn::Meta::NameValue(nv) = &node.meta {
            visit::visit_meta_name_value(self, nv);
        }
    }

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
            &ident_unraw(&node.ident),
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
        if let Some(last) = node.path.segments.last().map(|seg| ident_unraw(&seg.ident)) {
            let span = node
                .path
                .segments
                .first()
                .map_or_else(Span::call_site, |seg| seg.ident.span());
            if last == "include" && syn::parse2::<syn::LitStr>(node.tokens.clone()).is_err() {
                let (line, col) = span_pos(span);
                self.findings.push(
                    Finding::error(
                        "SR-C-PURE-CORE",
                        "non-literal `include!(...)` is forbidden in pure-core crate",
                        "pass a string literal path to `include!(\"...\")` so it can be scanned",
                    )
                    .with_file(self.rel_file.to_owned())
                    .with_span(line, col),
                );
            } else if FORBIDDEN_IO_MACROS.contains(&last.as_str()) {
                let (line, col) = span_pos(span);
                self.findings.push(
                    Finding::error(
                        "SR-C-PURE-CORE",
                        format!("forbidden I/O or file-embedding macro `{last}!` in pure-core crate"),
                        "remove stdio/embed macros from pure-core crates",
                    )
                    .with_file(self.rel_file.to_owned())
                    .with_span(line, col),
                );
            }
        }
        scan_macro_tokens(self.rel_file, &node.tokens, self.findings);
        visit::visit_macro(self, node);
    }
}

type UseSegment = (String, Span);
type UseStackItem<'a> = (&'a UseTree, Vec<UseSegment>);

fn scan_cfg_attr_list(visitor: &mut PureCoreAstVisitor<'_>, root_list: &syn::MetaList) {
    let mut stack = vec![root_list.tokens.clone()];
    while let Some(tokens) = stack.pop() {
        let Ok(metas) = syn::parse::Parser::parse2(
            syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            tokens.clone(),
        ) else {
            scan_macro_tokens(visitor.rel_file, &tokens, visitor.findings);
            continue;
        };
        for meta in metas {
            scan_cfg_attr_meta(visitor, meta, &mut stack);
        }
    }
}

fn scan_cfg_attr_meta(
    visitor: &mut PureCoreAstVisitor<'_>,
    meta: syn::Meta,
    stack: &mut Vec<proc_macro2::TokenStream>,
) {
    match meta {
        syn::Meta::List(inner) => {
            if syn_path_normalized(&inner.path) == "cfg_attr" {
                stack.push(inner.tokens);
            } else {
                scan_macro_tokens(visitor.rel_file, &inner.tokens, visitor.findings);
            }
        }
        syn::Meta::NameValue(nv) => {
            visit::visit_meta_name_value(visitor, &nv);
        }
        syn::Meta::Path(path) => {
            visitor.visit_path(&path);
        }
    }
}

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
            prefix.push((ident_unraw(&path_node.ident), path_node.ident.span()));
            ctx.stack.push((&path_node.tree, prefix));
        }
        UseTree::Group(group) => {
            for item in &group.items {
                ctx.stack.push((item, prefix.clone()));
            }
        }
        UseTree::Name(name_node) => {
            prefix.push((ident_unraw(&name_node.ident), name_node.ident.span()));
            check_use_rename_segments(ctx.rel_file, &prefix, name_node.ident.span(), ctx.findings);
        }
        UseTree::Rename(rename_node) => {
            let ident_name = ident_unraw(&rename_node.ident);
            if ident_name != "self" || prefix.is_empty() {
                prefix.push((ident_name, rename_node.ident.span()));
            }
            check_use_rename_segments(
                ctx.rel_file,
                &prefix,
                rename_node.ident.span(),
                ctx.findings,
            );
        }
        UseTree::Glob(glob_node) => {
            check_use_rename_segments(
                ctx.rel_file,
                &prefix,
                glob_node.star_token.span,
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
    } else if is_forbidden_io_macro_use(segments) {
        let (line, col) = span_pos(span);
        findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                format!("importing or aliasing forbidden I/O/embed macro `{joined}` in pure-core crate"),
                "remove stdio/env/embed macro imports from pure-core crates",
            )
            .with_file(rel_file.to_owned())
            .with_span(line, col),
        );
    }
}

fn is_forbidden_io_macro_use(segments: &[(String, Span)]) -> bool {
    let Some((last, _)) = segments.last() else {
        return false;
    };
    if last != "include" && !FORBIDDEN_IO_MACROS.contains(&last.as_str()) {
        return false;
    }
    let Some((first, _)) = segments.first() else {
        return false;
    };
    segments.len() == 1 || matches!(first.as_str(), "std" | "core" | "alloc" | "std_shims")
}
