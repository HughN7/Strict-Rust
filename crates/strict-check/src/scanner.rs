use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{Span, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Lit, LitStr, Meta, Token};
use walkdir::WalkDir;

use crate::config::{Waiver, discover_workspace_members, normalize_rel_path};
use crate::output::Finding;
use crate::waiver::{ExpectContext, check_expect_attr};

struct ScanCtx<'a> {
    root: &'a Path,
    canonical_root: PathBuf,
    waivers: &'a [Waiver],
    today_ymd: &'a str,
    visited: BTreeSet<PathBuf>,
    queue: VecDeque<PathBuf>,
    findings: Vec<Finding>,
}

#[must_use]
pub fn scan_workspace(root: &Path, waivers: &[Waiver], today_ymd: &str) -> Vec<Finding> {
    let canonical_root = match fs::canonicalize(root) {
        Ok(path) => path,
        Err(_) => root.to_path_buf(),
    };
    let mut ctx = ScanCtx {
        root,
        canonical_root,
        waivers,
        today_ymd,
        visited: BTreeSet::new(),
        queue: VecDeque::new(),
        findings: Vec::new(),
    };
    let members = match discover_workspace_members(root) {
        Ok(list) => list,
        Err(err) => {
            ctx.findings.push(
                Finding::error(
                    "SR-S-PARSE",
                    format!("could not enumerate workspace members: {err}"),
                    "fix root Cargo.toml so strict-check can scan workspace members",
                )
                .with_file("Cargo.toml"),
            );
            vec![root.to_path_buf()]
        }
    };

    for path in collect_initial_rs_files(&members) {
        let key = match fs::canonicalize(&path) {
            Ok(canon) => canon,
            Err(_) => path.clone(),
        };
        if ctx.visited.insert(key) {
            ctx.queue.push_back(path);
        }
    }

    while let Some(path) = ctx.queue.pop_front() {
        let included = scan_single_rs_file(&mut ctx, &path);
        queue_included_files(&mut ctx, &path, included);
    }

    ctx.findings
}

fn collect_initial_rs_files(members: &[PathBuf]) -> BTreeSet<PathBuf> {
    let mut initial_files = BTreeSet::new();
    for member in members {
        let walker = WalkDir::new(member)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                let name = entry.file_name().to_string_lossy();
                name != ".git" && name != "target"
            });

        let rs_paths = walker
            .filter_map(Result::ok)
            .filter(|entry| {
                entry.file_type().is_file()
                    && entry.path().extension().and_then(|ext| ext.to_str()) == Some("rs")
            })
            .map(|entry| entry.path().to_path_buf());
        initial_files.extend(rs_paths);
    }
    initial_files
}

fn scan_single_rs_file(ctx: &mut ScanCtx<'_>, path: &Path) -> Vec<PathBuf> {
    let rel = normalize_rel_path(ctx.root, path)
        .or_else(|| {
            let canon = fs::canonicalize(path).ok()?;
            normalize_rel_path(&ctx.canonical_root, &canon)
        })
        .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));

    let source = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            ctx.findings.push(
                Finding::error(
                    "SR-S-PARSE",
                    format!("could not read Rust source file: {err}"),
                    "ensure the file is valid UTF-8 and readable",
                )
                .with_file(rel),
            );
            return Vec::new();
        }
    };

    let syntax = match syn::parse_file(&source) {
        Ok(parsed) => parsed,
        Err(err) => {
            let (line, col) = span_pos(err.span());
            ctx.findings.push(
                Finding::error(
                    "SR-S-PARSE",
                    format!("failed to parse Rust file: {err}"),
                    "fix the syntax error so strict-check can scan this file",
                )
                .with_file(rel)
                .with_span(line, col),
            );
            return Vec::new();
        }
    };

    let is_in_src = rel.starts_with("src/") || rel.contains("/src/");
    let mut visitor = FileScanner {
        rel_path: rel,
        is_in_src,
        waivers: ctx.waivers,
        today_ymd: ctx.today_ymd,
        findings: &mut ctx.findings,
        included_paths: Vec::new(),
    };
    visitor.visit_file(&syntax);
    visitor.included_paths
}

fn queue_included_files(ctx: &mut ScanCtx<'_>, source_path: &Path, included: Vec<PathBuf>) {
    let parent = source_path.parent().unwrap_or(ctx.root);
    for rel_include in included {
        let candidate = parent.join(rel_include);
        let Ok(canon) = fs::canonicalize(&candidate) else {
            continue;
        };
        if canon.starts_with(&ctx.canonical_root) && canon.is_file() && ctx.visited.insert(canon.clone()) {
            ctx.queue.push_back(canon);
        }
    }
}

struct FileScanner<'a> {
    rel_path: String,
    is_in_src: bool,
    waivers: &'a [Waiver],
    today_ymd: &'a str,
    findings: &'a mut Vec<Finding>,
    included_paths: Vec<PathBuf>,
}

impl<'ast> Visit<'ast> for FileScanner<'_> {
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        let mut pending = vec![node.meta.clone()];
        while let Some(current) = pending.pop() {
            match current {
                Meta::Path(path) => self.check_path_meta(&path),
                Meta::NameValue(name_value) => self.check_name_value_meta(&name_value),
                Meta::List(list) => self.check_list_meta(&list, &mut pending),
            }
        }
        visit::visit_attribute(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.emit(
            "SR-S-UNSAFE",
            node.unsafe_token.span,
            "unsafe block is forbidden",
            "remove the unsafe block; workspace source must be safe Rust",
        );
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if let Some(tok) = node.sig.unsafety {
            self.emit(
                "SR-S-UNSAFE",
                tok.span,
                "unsafe fn is forbidden",
                "remove `unsafe` from the function signature",
            );
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if let Some(tok) = node.sig.unsafety {
            self.emit(
                "SR-S-UNSAFE",
                tok.span,
                "unsafe method is forbidden",
                "remove `unsafe` from the method signature",
            );
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if let Some(tok) = node.sig.unsafety {
            self.emit(
                "SR-S-UNSAFE",
                tok.span,
                "unsafe trait method is forbidden",
                "remove `unsafe` from the trait method signature",
            );
        }
        visit::visit_trait_item_fn(self, node);
    }

    fn visit_type_bare_fn(&mut self, node: &'ast syn::TypeBareFn) {
        if let Some(tok) = node.unsafety {
            self.emit(
                "SR-S-UNSAFE",
                tok.span,
                "unsafe fn pointer type is forbidden",
                "use a safe function pointer type instead",
            );
        }
        visit::visit_type_bare_fn(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if let Some(tok) = node.unsafety {
            self.emit(
                "SR-S-UNSAFE",
                tok.span,
                "unsafe impl is forbidden",
                "remove `unsafe impl`; workspace source must be safe Rust",
            );
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if let Some(tok) = node.unsafety {
            self.emit(
                "SR-S-UNSAFE",
                tok.span,
                "unsafe trait is forbidden",
                "remove `unsafe trait`; workspace source must be safe Rust",
            );
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        let span = node
            .unsafety
            .map_or(node.abi.extern_token.span, |tok| tok.span);
        let msg = if node.unsafety.is_some() {
            "unsafe extern block is forbidden"
        } else {
            "extern block is forbidden"
        };
        self.emit(
            "SR-S-UNSAFE",
            span,
            msg,
            "remove FFI extern blocks; workspace source must be safe Rust",
        );
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let last = last_segment_name(&node.path);
        let span = node
            .path
            .segments
            .first()
            .map_or_else(Span::call_site, |segment| segment.ident.span());
        match last.as_deref() {
            Some("asm" | "global_asm" | "naked_asm") => {
                self.emit(
                    "SR-S-NAKED",
                    span,
                    format!(
                        "inline assembly macro `{}` is forbidden",
                        path_to_string(&node.path)
                    ),
                    "remove inline or global assembly macros",
                );
            }
            Some("include") => {
                if let Ok(lit) = syn::parse2::<LitStr>(node.tokens.clone()) {
                    self.included_paths.push(PathBuf::from(lit.value()));
                }
            }
            Some(_) | None => {}
        }
        visit::visit_macro(self, node);
    }
}

impl FileScanner<'_> {
    fn check_path_meta(&mut self, path: &syn::Path) {
        let full = path_to_string(path);
        let span = path
            .segments
            .first()
            .map_or_else(Span::call_site, |segment| segment.ident.span());
        if full == "naked" {
            self.emit(
                "SR-S-NAKED",
                span,
                "naked function attribute is forbidden",
                "remove #[naked]; naked functions bypass safety checks",
            );
            return;
        }
        if self.is_in_src && is_mutants_skip_path(&full) {
            self.emit(
                "SR-S-MUTANTS-SKIP",
                span,
                "#[mutants::skip] is forbidden in src/",
                "remove #[mutants::skip]; record reviewer-approved equivalents in .cargo/mutants.toml",
            );
        }
    }

    fn check_name_value_meta(&mut self, name_value: &syn::MetaNameValue) {
        if path_to_string(&name_value.path) != "doc" {
            return;
        }
        let syn::Expr::Lit(expr_lit) = &name_value.value else {
            return;
        };
        let Lit::Str(lit_str) = &expr_lit.lit else {
            return;
        };
        if has_fenced_code_block(&lit_str.value()) {
            self.emit(
                "SR-S-DOCTEST",
                lit_str.span(),
                "fenced code block found in doc comment (doctests escape Clippy and unsafe checks)",
                "remove fenced code blocks from /// and //! comments and put examples in tests/",
            );
        }
    }

    fn check_list_meta(&mut self, list: &syn::MetaList, pending: &mut Vec<Meta>) {
        let full = path_to_string(&list.path);
        let last = last_segment_name(&list.path);
        let span = list
            .path
            .segments
            .first()
            .map_or_else(Span::call_site, |segment| segment.ident.span());

        if last.as_deref() == Some("allow") {
            self.emit(
                "SR-S-ALLOW",
                span,
                format!("lint suppression attribute `{full}(...)` is forbidden"),
                "fix the underlying lint violation instead of suppressing it",
            );
            return;
        }
        if last.as_deref() == Some("expect") {
            let mut expect_ctx = ExpectContext {
                rel_path: &self.rel_path,
                waivers: self.waivers,
                today_ymd: self.today_ymd,
                findings: self.findings,
            };
            check_expect_attr(&mut expect_ctx, span, &list.tokens);
            return;
        }
        if full == "unsafe" {
            self.emit(
                "SR-S-UNSAFE",
                span,
                "#[unsafe(...)] attribute is forbidden",
                "remove the #[unsafe(...)] attribute; safe Rust only",
            );
            if token_stream_contains_ident(&list.tokens, "naked") {
                self.emit(
                    "SR-S-NAKED",
                    span,
                    "#[unsafe(naked)] attribute is forbidden",
                    "remove #[unsafe(naked)]; naked assembly is out of scope",
                );
            }
            return;
        }
        if full == "cfg_attr" {
            self.queue_or_scan_cfg_attr(span, &list.tokens, pending);
            return;
        }
        if self.is_in_src && is_mutants_skip_path(&full) {
            self.emit(
                "SR-S-MUTANTS-SKIP",
                span,
                "#[mutants::skip] is forbidden in src/",
                "remove #[mutants::skip]; record reviewer-approved equivalents in .cargo/mutants.toml",
            );
        }
    }

    fn queue_or_scan_cfg_attr(
        &mut self,
        span: Span,
        tokens: &TokenStream,
        pending: &mut Vec<Meta>,
    ) {
        let parsed = syn::parse::Parser::parse2(
            Punctuated::<Meta, Token![,]>::parse_terminated,
            tokens.clone(),
        );
        if let Ok(items) = parsed {
            // Skip the first item (the cfg predicate); inspect all applied attributes.
            for nested in items.into_iter().skip(1) {
                pending.push(nested);
            }
            return;
        }

        let checks = [
            (
                "allow",
                "SR-S-ALLOW",
                "cfg_attr contains `allow` suppression",
                "remove `allow` from cfg_attr and fix the underlying lint violation",
                false,
            ),
            (
                "expect",
                "SR-S-EXPECT",
                "cfg_attr contains `expect` suppression",
                "remove `expect` from cfg_attr and fix the underlying lint violation",
                false,
            ),
            (
                "unsafe",
                "SR-S-UNSAFE",
                "cfg_attr contains `unsafe` attribute",
                "remove `unsafe` from cfg_attr",
                false,
            ),
            (
                "naked",
                "SR-S-NAKED",
                "cfg_attr contains `naked` attribute",
                "remove `naked` from cfg_attr",
                false,
            ),
            (
                "skip",
                "SR-S-MUTANTS-SKIP",
                "cfg_attr contains `skip` attribute in src/",
                "remove mutants::skip from cfg_attr",
                true,
            ),
        ];

        for (ident, rule, message, hint, src_only) in checks {
            if (!src_only || self.is_in_src) && token_stream_contains_ident(tokens, ident) {
                self.emit(rule, span, message, hint);
            }
        }
    }

    fn emit(&mut self, rule: &str, span: Span, message: impl Into<String>, fix_hint: &str) {
        let (line, col) = span_pos(span);
        self.findings.push(
            Finding::error(rule, message, fix_hint)
                .with_file(self.rel_path.clone())
                .with_span(line, col),
        );
    }
}

pub(crate) fn span_pos(span: Span) -> (Option<u32>, Option<u32>) {
    let start = span.start();
    let line = u32::try_from(start.line).ok();
    let col = u32::try_from(start.column.saturating_add(1)).ok();
    (line, col)
}

pub(crate) fn path_to_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn last_segment_name(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|segment| segment.ident.to_string())
}

fn is_mutants_skip_path(path: &str) -> bool {
    path == "mutants::skip"
        || path.ends_with("::mutants::skip")
        || path == "cargo_mutants::skip"
        || path.ends_with("::cargo_mutants::skip")
}

fn has_fenced_code_block(doc: &str) -> bool {
    doc.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("```") || trimmed.starts_with("~~~")
    })
}

fn token_stream_contains_ident(tokens: &TokenStream, needle: &str) -> bool {
    let mut stack: Vec<TokenTree> = tokens.clone().into_iter().collect();
    while let Some(tree) = stack.pop() {
        match tree {
            TokenTree::Ident(ident) if ident == needle => return true,
            TokenTree::Group(group) => stack.extend(group.stream()),
            TokenTree::Ident(_) | TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_snippet(code: &str, rel_path: &str, waivers: &[Waiver], today: &str) -> Vec<Finding> {
        let syntax = syn::parse_file(code).expect("snippet should parse");
        let mut findings = Vec::new();
        let is_in_src = rel_path.starts_with("src/") || rel_path.contains("/src/");
        let mut scanner = FileScanner {
            rel_path: rel_path.to_owned(),
            is_in_src,
            waivers,
            today_ymd: today,
            findings: &mut findings,
            included_paths: Vec::new(),
        };
        scanner.visit_file(&syntax);
        findings
    }

    #[test]
    fn cfg_attr_allow_is_caught() {
        let findings = scan_snippet(
            "#[cfg_attr(all(), allow(clippy::panic))]\npub fn f() {}\n",
            "crates/a/src/lib.rs",
            &[],
            "2026-12-25",
        );
        assert!(findings.iter().any(|finding| finding.rule == "SR-S-ALLOW"));
    }

    #[test]
    fn valid_waiver_allows_expect_and_expired_rejects() {
        let waiver = Waiver {
            id: String::from("SR-W-001"),
            file: String::from("crates/a/src/lib.rs"),
            lint: String::from("clippy::indexing_slicing"),
            reason: String::from("bounds proven"),
            expires: String::from("2027-03-31"),
        };
        let code = "#[expect(clippy::indexing_slicing, reason = \"SR-W-001\")]\npub fn f() {}\n";

        let ok = scan_snippet(
            code,
            "crates/a/src/lib.rs",
            std::slice::from_ref(&waiver),
            "2026-12-25",
        );
        assert!(ok.is_empty());

        let expired = scan_snippet(code, "crates/a/src/lib.rs", &[waiver], "2027-03-31");
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].rule, "SR-S-EXPECT");
    }

    #[test]
    fn doctest_fence_is_caught() {
        let findings = scan_snippet(
            "/// Example:\n/// ```rust\n/// unsafe {}\n/// ```\npub fn f() {}\n",
            "crates/a/src/lib.rs",
            &[],
            "2026-12-25",
        );
        assert!(findings.iter().any(|finding| finding.rule == "SR-S-DOCTEST"));
    }
}
