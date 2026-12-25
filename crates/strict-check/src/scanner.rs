use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{Span, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Lit, LitStr, Meta, Token};
use walkdir::WalkDir;

use crate::config::{Waiver, discover_workspace_members, is_unexpired, normalize_rel_path};
use crate::output::Finding;

#[must_use]
pub fn scan_workspace(root: &Path, waivers: &[Waiver], today_ymd: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();

    let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let members = match discover_workspace_members(root) {
        Ok(m) => m,
        Err(_) => vec![root.to_path_buf()],
    };

    let mut initial_files = BTreeSet::new();
    for member in members {
        for entry in WalkDir::new(&member)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                name != ".git" && name != "target"
            })
        {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            if !entry.file_type().is_file() {
                continue;
            }
            if entry.path().extension().and_then(|e| e.to_str()) == Some("rs") {
                initial_files.insert(entry.path().to_path_buf());
            }
        }
    }

    for path in initial_files {
        let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if visited.insert(key) {
            queue.push_back(path);
        }
    }

    while let Some(path) = queue.pop_front() {
        let rel = normalize_rel_path(root, &path)
            .or_else(|| {
                let canon = fs::canonicalize(&path).ok()?;
                normalize_rel_path(&canonical_root, &canon)
            })
            .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));

        let source = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                findings.push(Finding::error(
                    "SR-S-PARSE",
                    Some(rel),
                    None,
                    None,
                    format!("could not read Rust source file: {err}"),
                    "ensure the file is valid UTF-8 and readable",
                ));
                continue;
            }
        };

        let syntax = match syn::parse_file(&source) {
            Ok(f) => f,
            Err(err) => {
                let (line, col) = span_pos(err.span());
                findings.push(Finding::error(
                    "SR-S-PARSE",
                    Some(rel),
                    line,
                    col,
                    format!("failed to parse Rust file: {err}"),
                    "fix the syntax error so strict-check can scan this file",
                ));
                continue;
            }
        };

        let is_in_src = rel.starts_with("src/") || rel.contains("/src/");
        let mut visitor = FileScanner {
            rel_path: rel,
            is_in_src,
            waivers,
            today_ymd,
            findings: &mut findings,
            included_paths: Vec::new(),
        };
        visitor.visit_file(&syntax);

        let parent = path.parent().unwrap_or(root);
        for included in visitor.included_paths {
            let candidate = parent.join(included);
            if let Ok(canon) = fs::canonicalize(&candidate)
                && canon.starts_with(&canonical_root)
                && canon.is_file()
                && visited.insert(canon.clone())
            {
                queue.push_back(canon);
            }
        }
    }

    findings
}

fn span_pos(span: Span) -> (Option<u32>, Option<u32>) {
    let start = span.start();
    let line = u32::try_from(start.line).ok();
    let col = u32::try_from(start.column.saturating_add(1)).ok();
    (line, col)
}

fn path_to_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn last_segment_name(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|s| s.ident.to_string())
}

struct FileScanner<'a> {
    rel_path: String,
    is_in_src: bool,
    waivers: &'a [Waiver],
    today_ymd: &'a str,
    findings: &'a mut Vec<Finding>,
    included_paths: Vec<PathBuf>,
}

impl FileScanner<'_> {
    fn emit(&mut self, rule: &str, span: Span, message: impl Into<String>, fix_hint: &str) {
        let (line, col) = span_pos(span);
        self.findings.push(Finding::error(
            rule,
            Some(self.rel_path.clone()),
            line,
            col,
            message,
            fix_hint,
        ));
    }

    fn check_attr(&mut self, attr: &Attribute) {
        self.check_meta(&attr.meta);
    }

    fn check_meta(&mut self, meta: &Meta) {
        match meta {
            Meta::Path(path) => {
                let full = path_to_string(path);
                let span = path.segments.first().map_or_else(Span::call_site, |s| s.ident.span());
                if full == "naked" {
                    self.emit(
                        "SR-S-NAKED",
                        span,
                        "naked function attribute is forbidden",
                        "remove #[naked]; naked functions bypass safety checks",
                    );
                } else if self.is_in_src && is_mutants_skip_path(&full) {
                    self.emit(
                        "SR-S-MUTANTS-SKIP",
                        span,
                        "#[mutants::skip] is forbidden in src/",
                        "remove #[mutants::skip]; record reviewer-approved equivalents in .cargo/mutants.toml",
                    );
                }
            }
            Meta::NameValue(nv) => {
                let full = path_to_string(&nv.path);
                if full == "doc"
                    && let syn::Expr::Lit(expr_lit) = &nv.value
                    && let Lit::Str(lit_str) = &expr_lit.lit
                    && has_fenced_code_block(&lit_str.value())
                {
                    self.emit(
                        "SR-S-DOCTEST",
                        lit_str.span(),
                        "fenced code block found in doc comment (doctests escape Clippy and unsafe checks)",
                        "remove fenced code blocks from /// and //! comments and put examples in tests/",
                    );
                }
            }
            Meta::List(list) => {
                let full = path_to_string(&list.path);
                let last = last_segment_name(&list.path);
                let span = list
                    .path
                    .segments
                    .first()
                    .map_or_else(Span::call_site, |s| s.ident.span());

                if last.as_deref() == Some("allow") {
                    self.emit(
                        "SR-S-ALLOW",
                        span,
                        format!("lint suppression attribute `{full}(...)` is forbidden"),
                        "fix the underlying lint violation instead of suppressing it",
                    );
                } else if last.as_deref() == Some("expect") {
                    self.check_expect_attr(span, &list.tokens);
                } else if full == "unsafe" {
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
                } else if full == "cfg_attr" {
                    self.check_cfg_attr(span, &list.tokens);
                } else if self.is_in_src && is_mutants_skip_path(&full) {
                    self.emit(
                        "SR-S-MUTANTS-SKIP",
                        span,
                        "#[mutants::skip] is forbidden in src/",
                        "remove #[mutants::skip]; record reviewer-approved equivalents in .cargo/mutants.toml",
                    );
                }
            }
        }
    }

    fn check_expect_attr(&mut self, span: Span, tokens: &TokenStream) {
        let parsed = syn::parse::Parser::parse2(
            Punctuated::<Meta, Token![,]>::parse_terminated,
            tokens.clone(),
        );
        let Ok(items) = parsed else {
            self.emit(
                "SR-S-EXPECT",
                span,
                "unparseable #[expect(...)] attribute is forbidden",
                "remove #[expect(...)] or use a valid human-issued waiver ID in strict-rust.waivers.toml",
            );
            return;
        };

        let mut lints = Vec::new();
        let mut reason: Option<String> = None;

        for item in items {
            match item {
                Meta::Path(path) => lints.push(path_to_string(&path)),
                Meta::NameValue(nv) if path_to_string(&nv.path) == "reason" => {
                    if let syn::Expr::Lit(expr_lit) = nv.value
                        && let Lit::Str(lit_str) = expr_lit.lit
                    {
                        reason = Some(lit_str.value());
                    }
                }
                Meta::NameValue(_) | Meta::List(_) => {
                    self.emit(
                        "SR-S-EXPECT",
                        span,
                        "#[expect(...)] contains unsupported syntax",
                        "remove #[expect(...)] or reference a single waiver ID with reason = \"SR-W-...\"",
                    );
                    return;
                }
            }
        }

        let Some(waiver_id) = reason else {
            self.emit(
                "SR-S-EXPECT",
                span,
                "#[expect(...)] without a valid waiver reason is forbidden",
                "fix the lint violation or obtain a waiver in strict-rust.waivers.toml",
            );
            return;
        };

        if lints.is_empty() {
            self.emit(
                "SR-S-EXPECT",
                span,
                "#[expect(...)] does not name a lint",
                "remove #[expect(...)]",
            );
            return;
        }

        for lint in lints {
            let matching = self.waivers.iter().find(|w| w.id == waiver_id);
            match matching {
                None => {
                    self.emit(
                        "SR-S-EXPECT",
                        span,
                        format!(
                            "#[expect({lint}, reason = \"{waiver_id}\")] references an unregistered waiver"
                        ),
                        "fix the lint violation or ask the human to add the waiver to strict-rust.waivers.toml",
                    );
                }
                Some(waiver) => {
                    let waiver_file = waiver.file.replace('\\', "/");
                    if waiver_file != self.rel_path || waiver.lint != lint {
                        self.emit(
                            "SR-S-EXPECT",
                            span,
                            format!(
                                "waiver `{waiver_id}` does not match file `{}` and lint `{lint}`",
                                self.rel_path
                            ),
                            "ensure the waiver file and lint match exactly, or fix the lint violation",
                        );
                    } else if !is_unexpired(&waiver.expires, self.today_ymd) {
                        self.emit(
                            "SR-S-EXPECT",
                            span,
                            format!(
                                "waiver `{waiver_id}` expired on `{}` (today is `{}`)",
                                waiver.expires, self.today_ymd
                            ),
                            "fix the lint violation or ask the human to renew the waiver",
                        );
                    }
                }
            }
        }
    }

    fn check_cfg_attr(&mut self, span: Span, tokens: &TokenStream) {
        let parsed = syn::parse::Parser::parse2(
            Punctuated::<Meta, Token![,]>::parse_terminated,
            tokens.clone(),
        );
        match parsed {
            Ok(items) => {
                // Skip the first item (the cfg predicate); inspect all applied attributes.
                for nested in items.iter().skip(1) {
                    self.check_meta(nested);
                }
            }
            Err(_) => {
                if token_stream_contains_ident(tokens, "allow") {
                    self.emit(
                        "SR-S-ALLOW",
                        span,
                        "cfg_attr contains `allow` suppression",
                        "remove `allow` from cfg_attr and fix the underlying lint violation",
                    );
                }
                if token_stream_contains_ident(tokens, "expect") {
                    self.emit(
                        "SR-S-EXPECT",
                        span,
                        "cfg_attr contains `expect` suppression",
                        "remove `expect` from cfg_attr and fix the underlying lint violation",
                    );
                }
                if token_stream_contains_ident(tokens, "unsafe") {
                    self.emit(
                        "SR-S-UNSAFE",
                        span,
                        "cfg_attr contains `unsafe` attribute",
                        "remove `unsafe` from cfg_attr",
                    );
                }
                if token_stream_contains_ident(tokens, "naked") {
                    self.emit(
                        "SR-S-NAKED",
                        span,
                        "cfg_attr contains `naked` attribute",
                        "remove `naked` from cfg_attr",
                    );
                }
                if self.is_in_src && token_stream_contains_ident(tokens, "skip") {
                    self.emit(
                        "SR-S-MUTANTS-SKIP",
                        span,
                        "cfg_attr contains `skip` attribute in src/",
                        "remove mutants::skip from cfg_attr",
                    );
                }
            }
        }
    }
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
    for tree in tokens.clone() {
        match tree {
            TokenTree::Ident(ident) if ident == needle => return true,
            TokenTree::Group(group) => {
                if token_stream_contains_ident(&group.stream(), needle) {
                    return true;
                }
            }
            TokenTree::Ident(_) | TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
    false
}

impl<'ast> Visit<'ast> for FileScanner<'_> {
    fn visit_attribute(&mut self, node: &'ast Attribute) {
        self.check_attr(node);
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
            .map_or_else(Span::call_site, |s| s.ident.span());
        match last.as_deref() {
            Some("asm" | "global_asm" | "naked_asm") => {
                self.emit(
                    "SR-S-NAKED",
                    span,
                    format!("inline assembly macro `{}` is forbidden", path_to_string(&node.path)),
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
        assert!(findings.iter().any(|f| f.rule == "SR-S-ALLOW"));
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
        let code =
            "#[expect(clippy::indexing_slicing, reason = \"SR-W-001\")]\npub fn f() {}\n";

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
        assert!(findings.iter().any(|f| f.rule == "SR-S-DOCTEST"));
    }
}
