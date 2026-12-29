mod attrs;
pub(crate) mod macros;
mod targets;
mod tests_guard;
mod use_guard;

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::Span;
use syn::visit::{self, Visit};
use syn::Attribute;
use walkdir::WalkDir;

use crate::config::{Waiver, discover_workspace_members, normalize_rel_path};
use crate::output::Finding;

struct ScanQueueItem {
    path: PathBuf,
    member_dir: PathBuf,
    member_rel_path: String,
    is_in_src: bool,
}

struct ScanCtx<'a> {
    root: &'a Path,
    canonical_root: PathBuf,
    waivers: &'a [Waiver],
    today_ymd: &'a str,
    visited: BTreeSet<(PathBuf, bool)>,
    queue: VecDeque<ScanQueueItem>,
    findings: Vec<Finding>,
}

pub(super) struct IncludedRef {
    pub rel_path: PathBuf,
    pub alt_rel_path: Option<PathBuf>,
    pub span: Span,
    pub is_mod_path: bool,
    pub mod_subdir: PathBuf,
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

    for (path, member_dir) in collect_initial_rs_files(&mut ctx, &members) {
        let key = match fs::canonicalize(&path) {
            Ok(canon) => canon,
            Err(_) => path.clone(),
        };
        let canon_member = match fs::canonicalize(&member_dir) {
            Ok(canon) => canon,
            Err(_) => member_dir.clone(),
        };
        let member_rel = display_rel_path(&member_dir, &canon_member, &path);
        let is_in_src = !attrs::is_non_src_member_path(&member_rel);
        if ctx.visited.insert((key, is_in_src)) {
            ctx.queue.push_back(ScanQueueItem {
                path,
                member_dir,
                member_rel_path: member_rel,
                is_in_src,
            });
        }
    }

    while let Some(item) = ctx.queue.pop_front() {
        let included = scan_single_rs_file(&mut ctx, &item);
        queue_included_files(&mut ctx, &item, included);
    }

    ctx.findings
}

fn collect_initial_rs_files(
    ctx: &mut ScanCtx<'_>,
    members: &[PathBuf],
) -> BTreeSet<(PathBuf, PathBuf)> {
    let mut initial_files = BTreeSet::new();
    for member in members {
        let mut target_ctx = targets::TargetCollectCtx {
            root: ctx.root,
            canonical_root: &ctx.canonical_root,
            findings: &mut ctx.findings,
            out: &mut initial_files,
        };
        targets::collect_manifest_target_paths(&mut target_ctx, member);
        let walker = WalkDir::new(member)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| !crate::config::is_pruned_build_dir(ctx.root, entry.path()));

        for entry_result in walker {
            inspect_member_entry(ctx, member, entry_result, &mut initial_files);
        }
    }
    initial_files
}

fn inspect_member_entry(
    ctx: &mut ScanCtx<'_>,
    member: &Path,
    entry_result: Result<walkdir::DirEntry, walkdir::Error>,
    initial_files: &mut BTreeSet<(PathBuf, PathBuf)>,
) {
    let entry = match entry_result {
        Ok(found) => found,
        Err(err) => {
            ctx.findings.push(
                Finding::error(
                    "SR-S-PARSE",
                    format!("failed to traverse workspace member: {err}"),
                    "ensure workspace directories are readable and free of broken links",
                )
                .with_file(display_rel_path(ctx.root, &ctx.canonical_root, member)),
            );
            return;
        }
    };
    let path = entry.path();
    let is_rs = path.extension().and_then(|ext| ext.to_str()) == Some("rs");
    if entry.file_type().is_symlink() {
        if is_rs || path.is_dir() {
            let rel = display_rel_path(ctx.root, &ctx.canonical_root, path);
            ctx.findings.push(
                Finding::error(
                    "SR-S-PARSE",
                    format!("symlink `{rel}` inside workspace member is forbidden"),
                    "replace symlinks with regular files and directories inside the workspace",
                )
                .with_file(rel),
            );
        }
        return;
    }
    if entry.file_type().is_file() && is_rs {
        initial_files.insert((path.to_path_buf(), member.to_path_buf()));
    }
}

fn scan_single_rs_file(ctx: &mut ScanCtx<'_>, item: &ScanQueueItem) -> Vec<IncludedRef> {
    let rel = display_rel_path(ctx.root, &ctx.canonical_root, &item.path);

    let source = match fs::read_to_string(&item.path) {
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

    let mut visitor = FileScanner {
        rel_path: rel,
        member_rel_path: item.member_rel_path.clone(),
        is_in_src: item.is_in_src,
        in_external_mod_attr: false,
        waivers: ctx.waivers,
        today_ymd: ctx.today_ymd,
        findings: &mut ctx.findings,
        included_paths: Vec::new(),
        mod_dir_stack: Vec::new(),
    };
    visitor.visit_file(&syntax);
    visitor.included_paths
}

fn queue_included_files(
    ctx: &mut ScanCtx<'_>,
    item: &ScanQueueItem,
    included: Vec<IncludedRef>,
) {
    let source_path = &item.path;
    let source_rel = display_rel_path(ctx.root, &ctx.canonical_root, source_path);
    let parent = source_path.parent().unwrap_or(ctx.root);
    let canon_member = match fs::canonicalize(&item.member_dir) {
        Ok(path) => path,
        Err(_) => item.member_dir.clone(),
    };
    let expanded: Vec<(Span, String, PathBuf)> = included
        .into_iter()
        .flat_map(|inc| {
            let target = inc.rel_path.to_string_lossy().replace('\\', "/");
            let span = inc.span;
            attrs::resolve_include_candidates(source_path, parent, &inc)
                .into_iter()
                .map(move |cand| (span, target.clone(), cand))
        })
        .collect();
    for (span, display_target, candidate) in expanded {
        if fs::symlink_metadata(&candidate).is_ok_and(|meta| meta.file_type().is_symlink()) {
            emit_parse_span(&mut ctx.findings, &source_rel, span, &format!("included path `{display_target}` is a symlink, which is forbidden"));
            continue;
        }
        let canon = match fs::canonicalize(&candidate) {
            Ok(resolved) => resolved,
            Err(err) => {
                emit_parse_span(&mut ctx.findings, &source_rel, span, &format!("included path `{display_target}` could not be resolved: {err}"));
                continue;
            }
        };
        if !path_inside_root(&ctx.canonical_root, &canon) {
            emit_parse_span(&mut ctx.findings, &source_rel, span, &format!("included path `{display_target}` escapes the workspace root"));
            continue;
        }
        if !canon.is_file() {
            emit_parse_span(&mut ctx.findings, &source_rel, span, &format!("included path `{display_target}` is not a regular file"));
            continue;
        }
        if !path_inside_root(&canon_member, &canon) {
            emit_parse_span(&mut ctx.findings, &source_rel, span, &format!("included path `{display_target}` escapes its owning workspace member"));
        }
        attrs::check_non_src_include(ctx, item, &source_rel, span, &canon);
        if ctx.visited.insert((canon.clone(), item.is_in_src)) {
            let child_member_rel = display_rel_path(&item.member_dir, &canon_member, &canon);
            ctx.queue.push_back(ScanQueueItem {
                path: canon,
                member_dir: item.member_dir.clone(),
                member_rel_path: child_member_rel,
                is_in_src: item.is_in_src,
            });
        }
    }
}

fn display_rel_path(root: &Path, canonical_root: &Path, path: &Path) -> String {
    normalize_rel_path(root, path)
        .or_else(|| {
            let canon = fs::canonicalize(path).ok()?;
            normalize_rel_path(canonical_root, &canon)
        })
        .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"))
}

fn emit_parse_span(findings: &mut Vec<Finding>, rel_file: &str, span: Span, message: &str) {
    let (line, col) = span_pos(span);
    findings.push(
        Finding::error(
            "SR-S-PARSE",
            message,
            "ensure included files and #[path] targets are regular files inside the workspace root",
        )
        .with_file(rel_file)
        .with_span(line, col),
    );
}

fn path_inside_root(canonical_root: &Path, candidate: &Path) -> bool {
    let normalize = |path: &Path| {
        let raw = path.to_string_lossy();
        let trimmed = if cfg!(windows) {
            raw.strip_prefix("\\\\?\\").unwrap_or(&raw)
        } else {
            &raw
        };
        let slashes = trimmed.replace('\\', "/");
        if cfg!(windows) {
            slashes.to_ascii_lowercase()
        } else {
            slashes
        }
    };
    let root_norm = normalize(canonical_root);
    let cand_norm = normalize(candidate);
    let root_trim = root_norm.trim_end_matches('/');
    cand_norm == root_trim || cand_norm.starts_with(&format!("{root_trim}/"))
}

pub(super) struct FileScanner<'a> {
    pub rel_path: String,
    pub member_rel_path: String,
    pub is_in_src: bool,
    pub in_external_mod_attr: bool,
    pub waivers: &'a [Waiver],
    pub today_ymd: &'a str,
    pub findings: &'a mut Vec<Finding>,
    pub included_paths: Vec<IncludedRef>,
    pub mod_dir_stack: Vec<String>,
}

impl<'ast> Visit<'ast> for FileScanner<'_> {
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        let is_inner = matches!(node.style, syn::AttrStyle::Inner(_));
        attrs::check_meta_tree(self, node.meta.clone(), is_inner);
        visit::visit_attribute(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        let orig = ident_name(&node.ident);
        if self.is_in_src && matches!(orig.as_str(), "mutants" | "cargo_mutants") {
            self.emit(
                "SR-S-MUTANTS-SKIP",
                node.ident.span(),
                "`extern crate mutants` is forbidden in src/",
                "remove the extern crate mutants declaration",
            );
        }
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let is_inline = node.content.is_some();
        let has_path_attr = node
            .attrs
            .iter()
            .any(|attr| last_segment_name(attr.path()).as_deref() == Some("path"));
        let is_plain_ext_tests =
            !is_inline && ident_name(&node.ident) == "tests" && !has_path_attr;
        let prev_ext = self.in_external_mod_attr;
        self.in_external_mod_attr = !is_inline;
        for attr in &node.attrs {
            let is_plain_inline_path = is_inline
                && matches!(
                    &attr.meta,
                    syn::Meta::NameValue(nv)
                        if path_to_string(&nv.path) == "path"
                            && matches!(&nv.value, syn::Expr::Lit(lit) if matches!(lit.lit, syn::Lit::Str(_)))
                );
            if is_plain_inline_path || (is_plain_ext_tests && tests_guard::is_exact_cfg_test_attr(attr)) {
                continue;
            }
            let is_inner = matches!(attr.style, syn::AttrStyle::Inner(_));
            attrs::check_meta_tree(self, attr.meta.clone(), is_inner);
        }
        self.in_external_mod_attr = prev_ext;
        if let Some((_, items)) = &node.content {
            let pushed_dir = attrs::resolve_inline_mod_dir(self, node);
            self.mod_dir_stack.push(pushed_dir);
            for item in items {
                self.visit_item(item);
            }
            let _ = self.mod_dir_stack.pop();
        } else if !self.mod_dir_stack.is_empty()
            && !node.attrs.iter().any(|attr| last_segment_name(attr.path()).as_deref() == Some("path"))
        {
            self.included_paths.push(IncludedRef {
                rel_path: PathBuf::from(format!("{}.rs", ident_name(&node.ident))),
                alt_rel_path: Some(PathBuf::from(format!("{}/mod.rs", ident_name(&node.ident)))),
                span: node.ident.span(),
                is_mod_path: true,
                mod_subdir: self.current_mod_subdir(),
            });
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        use_guard::check_forbidden_use_alias(self, &node.tree);
        visit::visit_item_use(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.emit("SR-S-UNSAFE", node.unsafe_token.span, "unsafe block is forbidden", "remove the unsafe block; workspace source must be safe Rust");
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.emit_if_unsafe(node.sig.unsafety, "unsafe fn is forbidden", "remove `unsafe` from the function signature");
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.emit_if_unsafe(node.sig.unsafety, "unsafe method is forbidden", "remove `unsafe` from the method signature");
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.emit_if_unsafe(node.sig.unsafety, "unsafe trait method is forbidden", "remove `unsafe` from the trait method signature");
        visit::visit_trait_item_fn(self, node);
    }

    fn visit_type_bare_fn(&mut self, node: &'ast syn::TypeBareFn) {
        self.emit_if_unsafe(node.unsafety, "unsafe fn pointer type is forbidden", "use a safe function pointer type instead");
        visit::visit_type_bare_fn(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        self.emit_if_unsafe(node.unsafety, "unsafe impl is forbidden", "remove `unsafe impl`; workspace source must be safe Rust");
        visit::visit_item_impl(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        self.emit_if_unsafe(node.unsafety, "unsafe trait is forbidden", "remove `unsafe trait`; workspace source must be safe Rust");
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
                macros::check_include_tokens(self, span, &node.tokens);
            }
            Some(_) | None => {
                for meta in macros::collect_macro_metas(self, &node.tokens) {
                    attrs::check_meta_tree(self, meta, false);
                }
            }
        }
        visit::visit_macro(self, node);
    }
}

impl FileScanner<'_> {
    pub(super) fn current_mod_subdir(&self) -> PathBuf {
        let mut path = PathBuf::new();
        for segment in &self.mod_dir_stack {
            path.push(segment);
        }
        path
    }

    pub(super) fn emit_if_unsafe(&mut self, tok: Option<syn::token::Unsafe>, msg: &str, hint: &str) {
        if let Some(unsafe_tok) = tok {
            self.emit("SR-S-UNSAFE", unsafe_tok.span, msg, hint);
        }
    }

    pub(super) fn emit(
        &mut self,
        rule: &str,
        span: Span,
        message: impl Into<String>,
        fix_hint: &str,
    ) {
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
        .map(|segment| ident_name(&segment.ident))
        .collect::<Vec<_>>()
        .join("::")
}

pub(super) fn last_segment_name(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|segment| ident_name(&segment.ident))
}

pub(crate) fn ident_name(ident: &proc_macro2::Ident) -> String {
    let raw = ident.to_string();
    raw.strip_prefix("r#").unwrap_or(&raw).to_owned()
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
            member_rel_path: rel_path
                .split_once("/src/")
                .map_or_else(|| rel_path.to_owned(), |(_, rest)| format!("src/{rest}")),
            is_in_src,
            in_external_mod_attr: false,
            waivers,
            today_ymd: today,
            findings: &mut findings,
            included_paths: Vec::new(),
            mod_dir_stack: Vec::new(),
        };
        scanner.visit_file(&syntax);
        findings
    }

    #[test]
    fn cfg_attr_allow_and_warn_are_caught() {
        let allow_findings = scan_snippet(
            "#[cfg_attr(all(), allow(clippy::panic))]\npub fn f() {}\n",
            "crates/a/src/lib.rs",
            &[],
            "2026-12-25",
        );
        assert!(allow_findings.iter().any(|finding| finding.rule == "SR-S-ALLOW"));

        let warn_findings = scan_snippet(
            "#![warn(clippy::unwrap_used)]\n#[cfg_attr(all(), warn(clippy::panic))]\npub fn g() {}\n",
            "crates/a/src/lib.rs",
            &[],
            "2026-12-25",
        );
        let warn_count = warn_findings
            .iter()
            .filter(|finding| finding.rule == "SR-S-WARN")
            .count();
        assert_eq!(warn_count, 2);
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
    fn doctest_fenced_indented_concat_and_include_str_are_caught() {
        let fenced = scan_snippet(
            "/// Example:\n/// ```rust\n/// unsafe {}\n/// ```\npub fn f() {}\n",
            "crates/a/src/lib.rs",
            &[],
            "2026-12-25",
        );
        assert!(fenced.iter().any(|finding| finding.rule == "SR-S-DOCTEST"));

        let indented = scan_snippet(
            "/// Normal prose.\n///     unsafe {}\npub fn f() {}\n",
            "crates/a/src/lib.rs",
            &[],
            "2026-12-25",
        );
        assert!(indented.iter().any(|finding| finding.rule == "SR-S-DOCTEST"));

        let tabbed = scan_snippet(
            "///\tunsafe {}\npub fn f() {}\n",
            "crates/a/src/lib.rs",
            &[],
            "2026-12-25",
        );
        assert!(tabbed.iter().any(|finding| finding.rule == "SR-S-DOCTEST"));

        let concat_doc = scan_snippet(
            "#[doc = concat!(\"```rust\\n\", \"unsafe {}\\n\", \"```\")]\npub fn f() {}\n",
            "crates/a/src/lib.rs",
            &[],
            "2026-12-25",
        );
        assert!(concat_doc.iter().any(|finding| finding.rule == "SR-S-DOCTEST"));

        let include_doc = scan_snippet(
            "#[doc = include_str!(\"README.md\")]\npub fn f() {}\n",
            "crates/a/src/lib.rs",
            &[],
            "2026-12-25",
        );
        assert!(include_doc.iter().any(|finding| finding.rule == "SR-S-DOCTEST"));

        let clean_prose = scan_snippet(
            "/// Normal doc comment with   three spaces.\npub fn f() {}\n",
            "crates/a/src/lib.rs",
            &[],
            "2026-12-25",
        );
        assert!(clean_prose.is_empty());
    }

    #[test]
    fn macro_rules_attrs_and_unsafe_are_caught_without_false_positive_on_meta_vars() {
        let evil_macro = r#"
macro_rules! sneaky {
    () => {
        #[allow(clippy::unwrap_used)]
        #[warn(clippy::panic)]
        #[expect(clippy::expect_used, reason = "fake")]
        #[mutants::skip]
        #[cfg_attr(all(), mutants::skip)]
        #[unsafe(naked)]
        pub fn bad() {
            unsafe {}
        }
    };
}
"#;
        let findings = scan_snippet(evil_macro, "crates/a/src/lib.rs", &[], "2026-12-25");
        assert!(findings.iter().any(|finding| finding.rule == "SR-S-ALLOW"));
        assert!(findings.iter().any(|finding| finding.rule == "SR-S-WARN"));
        assert!(findings.iter().any(|finding| finding.rule == "SR-S-EXPECT"));
        assert!(findings.iter().any(|finding| finding.rule == "SR-S-MUTANTS-SKIP"));
        assert!(findings.iter().any(|finding| finding.rule == "SR-S-NAKED"));
        assert!(findings.iter().any(|finding| finding.rule == "SR-S-UNSAFE"));

        let clean_macro = r#"
macro_rules! make_fn {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        pub fn $name() -> u32 { 1 }
    };
}
"#;
        let clean = scan_snippet(clean_macro, "crates/a/src/lib.rs", &[], "2026-12-25");
        assert!(clean.is_empty(), "unexpected findings: {clean:?}");
    }

    #[test]
    fn path_attr_and_include_non_rs_or_escape_are_handled() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/app/src")).expect("mkdir app");
        fs::create_dir_all(root.join("shared")).expect("mkdir shared");
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n")
            .expect("write root");
        fs::write(
            root.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
        )
        .expect("write app");
        fs::write(root.join("shared/evil.rs"), "pub fn boom() { unsafe {} }\n")
            .expect("write evil");
        fs::write(root.join("crates/app/src/snippet.inc"), "pub fn hidden() { unsafe {} }\n")
            .expect("write snippet");
        fs::write(
            root.join("crates/app/src/lib.rs"),
            "#[path = \"../../../shared/evil.rs\"]\nmod evil;\ninclude!(\"snippet.inc\");\ninclude!(concat!(\"a\", \".rs\"));\n",
        )
        .expect("write lib");

        let findings = scan_workspace(root, &[], "2026-12-25");
        let unsafe_hits = findings
            .iter()
            .filter(|finding| finding.rule == "SR-S-UNSAFE")
            .count();
        assert_eq!(unsafe_hits, 2);
        assert!(findings.iter().any(|finding| finding.rule == "SR-S-PARSE"));
    }
}
