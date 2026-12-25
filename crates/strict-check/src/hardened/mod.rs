mod bolero;
mod no_panic;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::TokenTree;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, Lit};

use crate::config::{StrictRustConfig, discover_workspace_members, normalize_rel_path};
use crate::env_scrub::ScrubbedEnv;
use crate::output::Finding;

#[derive(Debug, Clone)]
pub(super) struct MemberPackage {
    pub pkg_name: String,
    pub dir: PathBuf,
    pub rel_manifest: String,
    pub manifest: toml::Value,
}

#[derive(Debug, Clone)]
pub(super) struct IncludedTarget {
    pub rel_path: PathBuf,
    pub is_mod_path: bool,
}

#[must_use]
pub fn run_hardened_gates(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let members = collect_member_packages(root, &mut findings);
    findings.extend(bolero::check_bolero_gate(root, config, env, &members));
    findings.extend(no_panic::check_no_panic_gate(root, config, env, &members));
    findings
}

pub(super) fn collect_member_packages(
    root: &Path,
    findings: &mut Vec<Finding>,
) -> Vec<MemberPackage> {
    let member_dirs = match discover_workspace_members(root) {
        Ok(dirs) => dirs,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-H-BOLERO",
                    format!("could not enumerate workspace members: {err}"),
                    "fix root Cargo.toml so hardened gates can inspect workspace members",
                )
                .with_file("Cargo.toml"),
            );
            return Vec::new();
        }
    };

    let mut packages = Vec::new();
    for dir in member_dirs {
        let manifest_path = dir.join("Cargo.toml");
        let rel_manifest = normalize_rel_path(root, &manifest_path)
            .unwrap_or_else(|| String::from("Cargo.toml"));
        let Ok(content) = fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(manifest) = toml::from_str::<toml::Value>(&content) else {
            continue;
        };
        let Some(pkg_name) = manifest
            .get("package")
            .and_then(|pkg| pkg.get("name"))
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };
        packages.push(MemberPackage {
            pkg_name,
            dir,
            rel_manifest,
            manifest,
        });
    }
    packages
}

pub(super) fn resolve_include_target(
    source_path: &Path,
    member_dir: &Path,
    target: &IncludedTarget,
) -> Option<PathBuf> {
    let parent = source_path.parent()?;
    let direct = parent.join(&target.rel_path);
    let candidate = if !target.is_mod_path || direct.exists() {
        direct
    } else if let Some(stem) = source_path.file_stem().and_then(|name| name.to_str())
        && !matches!(stem, "lib" | "main" | "mod")
        && parent.join(stem).join(&target.rel_path).exists()
    {
        parent.join(stem).join(&target.rel_path)
    } else {
        direct
    };

    if fs::symlink_metadata(&candidate).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return None;
    }
    let canon_member = fs::canonicalize(member_dir).ok()?;
    let canon_cand = fs::canonicalize(&candidate).ok()?;
    if !canon_cand.is_file() || !path_inside_dir(&canon_member, &canon_cand) {
        return None;
    }
    Some(canon_cand)
}

pub(super) fn path_inside_dir(dir: &Path, candidate: &Path) -> bool {
    let norm_dir = normalize_cmp_path(dir);
    let norm_cand = normalize_cmp_path(candidate);
    let trimmed = norm_dir.trim_end_matches('/');
    norm_cand == trimmed || norm_cand.starts_with(&format!("{trimmed}/"))
}

fn normalize_cmp_path(path: &Path) -> String {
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

pub(super) fn collect_rs_includes(
    syntax: &syn::File,
    skip_cfg_test: bool,
) -> Vec<IncludedTarget> {
    struct IncludeCollector {
        skip_cfg_test: bool,
        targets: Vec<IncludedTarget>,
    }

    impl<'ast> Visit<'ast> for IncludeCollector {
        fn visit_item(&mut self, item: &'ast syn::Item) {
            if self.skip_cfg_test && has_cfg_test_attr(item_attrs(item)) {
                return;
            }
            visit::visit_item(self, item);
        }

        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if self.skip_cfg_test && has_cfg_test_attr(&node.attrs) {
                return;
            }
            collect_attr_included_targets(&node.attrs, &mut self.targets);
            visit::visit_item_mod(self, node);
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            collect_macro_include_target(node, &mut self.targets);
            visit::visit_macro(self, node);
        }
    }

    let mut collector = IncludeCollector {
        skip_cfg_test,
        targets: Vec::new(),
    };
    collector.visit_file(syntax);
    collector.targets
}

pub(super) fn collect_attr_included_targets(attrs: &[Attribute], out: &mut Vec<IncludedTarget>) {
    for attr in attrs {
        if let syn::Meta::NameValue(nv) = &attr.meta
            && path_segments_string(&nv.path) == "path"
            && let Expr::Lit(expr_lit) = &nv.value
            && let Lit::Str(lit_str) = &expr_lit.lit
        {
            out.push(IncludedTarget {
                rel_path: PathBuf::from(lit_str.value()),
                is_mod_path: true,
            });
        }
    }
}

pub(super) fn collect_macro_include_target(mac: &syn::Macro, out: &mut Vec<IncludedTarget>) {
    let Some(last) = mac.path.segments.last().map(|seg| seg.ident.to_string()) else {
        return;
    };
    if last == "include"
        && let Ok(lit) = syn::parse2::<syn::LitStr>(mac.tokens.clone())
    {
        out.push(IncludedTarget {
            rel_path: PathBuf::from(lit.value()),
            is_mod_path: false,
        });
    }
}

pub(super) fn has_cfg_test_attr(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        let syn::Meta::List(list) = &attr.meta else {
            continue;
        };
        if path_segments_string(&list.path) != "cfg" {
            continue;
        }
        let tokens: Vec<TokenTree> = list.tokens.clone().into_iter().collect();
        if let [TokenTree::Ident(ident)] = tokens.as_slice()
            && ident == "test"
        {
            return true;
        }
    }
    false
}

pub(super) fn path_segments_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|seg| seg.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

pub(super) fn display_rel_path(root: &Path, path: &Path) -> String {
    if let Some(rel) = normalize_rel_path(root, path) {
        rel
    } else {
        path.to_string_lossy().replace('\\', "/")
    }
}

pub(super) fn truncate_snippet(stdout: &[u8], stderr: &[u8]) -> String {
    let out = String::from_utf8_lossy(stdout);
    let err = String::from_utf8_lossy(stderr);
    let combined = format!("{}\n{}", err.trim(), out.trim());
    let trimmed = combined.trim();
    let mut snippet: String = trimmed.chars().take(600).collect();
    if trimmed.chars().count() > 600 {
        snippet.push_str("...");
    }
    snippet
}

pub(super) fn item_attrs(item: &syn::Item) -> &[Attribute] {
    match item {
        syn::Item::Const(node) => &node.attrs,
        syn::Item::Enum(node) => &node.attrs,
        syn::Item::ExternCrate(node) => &node.attrs,
        syn::Item::Fn(node) => &node.attrs,
        syn::Item::ForeignMod(node) => &node.attrs,
        syn::Item::Impl(node) => &node.attrs,
        syn::Item::Macro(node) => &node.attrs,
        syn::Item::Mod(node) => &node.attrs,
        syn::Item::Static(node) => &node.attrs,
        syn::Item::Struct(node) => &node.attrs,
        syn::Item::Trait(node) => &node.attrs,
        syn::Item::TraitAlias(node) => &node.attrs,
        syn::Item::Type(node) => &node.attrs,
        syn::Item::Union(node) => &node.attrs,
        syn::Item::Use(node) => &node.attrs,
        syn::Item::Verbatim(_) | _ => &[],
    }
}

pub(super) fn is_test_rs_path(member_dir: &Path, path: &Path) -> bool {
    let Some(rel) = normalize_rel_path(member_dir, path) else {
        return false;
    };
    rel == "tests.rs"
        || rel.starts_with("tests/")
        || rel.ends_with("/tests.rs")
        || rel.contains("/tests/")
}

pub(super) fn insert_canon_unique(visited: &mut BTreeSet<PathBuf>, path: &Path) -> bool {
    if let Ok(canon) = fs::canonicalize(path) {
        visited.insert(canon)
    } else {
        visited.insert(path.to_path_buf())
    }
}
