use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{Span, TokenTree};
use syn::visit::{self, Visit};
use syn::Attribute;

use crate::config::{discover_workspace_members, normalize_rel_path};
use crate::output::Finding;
use crate::scanner::span_pos;

use super::pure_core_deps::FORBIDDEN_CRATES;
use super::shared::{IncludeRef, extract_attr_mod_paths, normalize_cmp_path, syn_path_normalized};

#[derive(Debug, Clone)]
pub(super) struct PureCoreMember {
    pub pkg_name: String,
    pub dir: PathBuf,
    pub rel_manifest: String,
    pub manifest: toml::Value,
}

#[derive(Debug, Clone)]
pub(super) struct WsDepSpec {
    pub package_name: String,
    pub path: Option<String>,
}

pub(super) struct WorkspaceCatalog {
    pub by_name: BTreeMap<String, PureCoreMember>,
    pub dir_to_name: BTreeMap<String, String>,
    pub ws_deps: BTreeMap<String, WsDepSpec>,
}

pub(super) struct ManifestScanCtx<'a> {
    pub root: &'a Path,
    pub member: &'a PureCoreMember,
    pub core_set: &'a BTreeSet<&'a str>,
    pub dir_to_name: &'a BTreeMap<String, String>,
    pub ws_deps: &'a BTreeMap<String, WsDepSpec>,
    pub findings: &'a mut Vec<Finding>,
}

pub(super) fn build_workspace_catalog(
    root: &Path,
    findings: &mut Vec<Finding>,
) -> WorkspaceCatalog {
    let mut by_name = BTreeMap::new();
    let mut dir_to_name = BTreeMap::new();
    let ws_deps = parse_workspace_deps(root);

    let member_dirs = match discover_workspace_members(root) {
        Ok(dirs) => dirs,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-C-PURE-CORE",
                    format!("could not enumerate workspace members: {err}"),
                    "fix root Cargo.toml so pure-core crates can be resolved",
                )
                .with_file("Cargo.toml"),
            );
            return WorkspaceCatalog {
                by_name,
                dir_to_name,
                ws_deps,
            };
        }
    };

    for dir in member_dirs {
        let manifest_path = dir.join("Cargo.toml");
        let rel_manifest = match normalize_rel_path(root, &manifest_path) {
            Some(rel) => rel,
            None => String::from("Cargo.toml"),
        };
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
        let canon_key = canonical_dir_key(&dir);
        dir_to_name.insert(canon_key, pkg_name.clone());
        by_name.insert(
            pkg_name.clone(),
            PureCoreMember {
                pkg_name,
                dir,
                rel_manifest,
                manifest,
            },
        );
    }

    WorkspaceCatalog {
        by_name,
        dir_to_name,
        ws_deps,
    }
}

pub(super) fn check_member_manifest(ctx: &mut ManifestScanCtx<'_>) {
    let tables = collect_non_dev_dep_tables(&ctx.member.manifest);
    for (section, table) in tables {
        for (dep_key, spec) in table {
            check_single_manifest_dep(ctx, &section, dep_key, spec);
        }
    }
    super::pure_core_deps::check_transitive_non_dev_deps(ctx);
}

fn parse_workspace_deps(root: &Path) -> BTreeMap<String, WsDepSpec> {
    let mut out = BTreeMap::new();
    let Ok(content) = fs::read_to_string(root.join("Cargo.toml")) else {
        return out;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&content) else {
        return out;
    };
    let Some(ws_deps) = parsed
        .get("workspace")
        .and_then(|ws| ws.get("dependencies"))
        .and_then(toml::Value::as_table)
    else {
        return out;
    };
    for (dep_key, spec) in ws_deps {
        let ws_spec = match spec.as_table() {
            Some(table) => WsDepSpec {
                package_name: table
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(dep_key.as_str())
                    .to_owned(),
                path: table
                    .get("path")
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned),
            },
            None => WsDepSpec {
                package_name: dep_key.clone(),
                path: None,
            },
        };
        out.insert(dep_key.clone(), ws_spec);
    }
    out
}

pub(super) fn collect_non_dev_dep_tables(
    manifest: &toml::Value,
) -> Vec<(String, &toml::map::Map<String, toml::Value>)> {
    let mut tables = Vec::new();
    for section in ["dependencies", "build-dependencies"] {
        if let Some(table) = manifest.get(section).and_then(toml::Value::as_table) {
            tables.push((String::from(section), table));
        }
    }
    let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) else {
        return tables;
    };
    for (triple, cfg) in targets {
        push_target_non_dev_tables(triple, cfg, &mut tables);
    }
    tables
}

fn push_target_non_dev_tables<'a>(
    triple: &str,
    cfg: &'a toml::Value,
    tables: &mut Vec<(String, &'a toml::map::Map<String, toml::Value>)>,
) {
    for section in ["dependencies", "build-dependencies"] {
        if let Some(table) = cfg.get(section).and_then(toml::Value::as_table) {
            tables.push((format!("target.{triple}.{section}"), table));
        }
    }
}

fn check_single_manifest_dep(
    ctx: &mut ManifestScanCtx<'_>,
    section: &str,
    dep_key: &str,
    spec: &toml::Value,
) {
    let (resolved_pkg, resolved_path) = resolve_dep_target(ctx, dep_key, spec);
    let normalized_pkg = resolved_pkg.replace('_', "-");
    if FORBIDDEN_CRATES.contains(&resolved_pkg.as_str())
        || FORBIDDEN_CRATES.contains(&normalized_pkg.as_str())
    {
        ctx.findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                format!(
                    "pure-core crate `{}` depends on forbidden capability/I/O crate `{resolved_pkg}` in [{section}]",
                    ctx.member.pkg_name
                ),
                "remove the I/O or async runtime dependency from the pure-core crate",
            )
            .with_file(ctx.member.rel_manifest.clone()),
        );
    }

    if let Some(dep_path) = resolved_path {
        check_manifest_path_dep(ctx, section, dep_key, &dep_path);
    }
}

fn check_manifest_path_dep(
    ctx: &mut ManifestScanCtx<'_>,
    section: &str,
    dep_key: &str,
    dep_path: &Path,
) {
    let key = canonical_dir_key(dep_path);
    match ctx.dir_to_name.get(&key) {
        Some(target_pkg) if ctx.core_set.contains(target_pkg.as_str()) => {}
        Some(target_pkg) => {
            ctx.findings.push(
                Finding::error(
                    "SR-C-PURE-CORE",
                    format!(
                        "pure-core crate `{}` depends on non-core workspace crate `{target_pkg}` in [{section}]",
                        ctx.member.pkg_name
                    ),
                    "only depend on pure-core crates listed in `[proof].core_crates`",
                )
                .with_file(ctx.member.rel_manifest.clone()),
            );
        }
        None => {
            ctx.findings.push(
                Finding::error(
                    "SR-C-PURE-CORE",
                    format!(
                        "pure-core crate `{}` has path dependency `{dep_key}` in [{section}] outside `[proof].core_crates`",
                        ctx.member.pkg_name
                    ),
                    "remove non-core path dependencies from pure-core crates",
                )
                .with_file(ctx.member.rel_manifest.clone()),
            );
        }
    }
}

fn resolve_dep_target(
    ctx: &ManifestScanCtx<'_>,
    dep_key: &str,
    spec: &toml::Value,
) -> (String, Option<PathBuf>) {
    let Some(table) = spec.as_table() else {
        return (dep_key.to_owned(), None);
    };
    if table.get("workspace").and_then(toml::Value::as_bool) == Some(true)
        && let Some(ws_spec) = ctx.ws_deps.get(dep_key)
    {
        let pkg = ws_spec.package_name.clone();
        let path = ws_spec.path.as_deref().map(|rel| ctx.root.join(rel));
        return (pkg, path);
    }
    let pkg = table
        .get("package")
        .and_then(toml::Value::as_str)
        .unwrap_or(dep_key)
        .to_owned();
    let path = table
        .get("path")
        .and_then(toml::Value::as_str)
        .map(|rel| ctx.member.dir.join(rel));
    (pkg, path)
}

fn canonical_dir_key(path: &Path) -> String {
    match fs::canonicalize(path) {
        Ok(resolved) => normalize_cmp_path(&resolved),
        Err(_) => normalize_cmp_path(path),
    }
}

pub(super) fn collect_non_test_includes(syntax: &syn::File) -> Vec<IncludeRef> {
    struct Collector {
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
            let mod_paths = extract_attr_mod_paths(&node.attrs);
            if !mod_paths.is_empty() {
                for rel_path in mod_paths {
                    self.targets.push(IncludeRef {
                        rel_path,
                        is_mod_path: true,
                    });
                }
            } else if node.content.is_none() {
                let mod_name = node.ident.to_string();
                self.targets.push(IncludeRef {
                    rel_path: PathBuf::from(format!("{mod_name}.rs")),
                    is_mod_path: true,
                });
                self.targets.push(IncludeRef {
                    rel_path: PathBuf::from(format!("{mod_name}/mod.rs")),
                    is_mod_path: true,
                });
            }
            visit::visit_item_mod(self, node);
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if node
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "include")
                && let Ok(lit) = syn::parse2::<syn::LitStr>(node.tokens.clone())
            {
                self.targets.push(IncludeRef {
                    rel_path: PathBuf::from(lit.value()),
                    is_mod_path: false,
                });
            }
            visit::visit_macro(self, node);
        }
    }

    let mut collector = Collector {
        targets: Vec::new(),
    };
    collector.visit_file(syntax);
    collector.targets
}

pub(super) fn has_exact_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let syn::Meta::List(list) = &attr.meta else {
            return false;
        };
        if syn_path_normalized(&list.path) != "cfg" {
            return false;
        }
        let tokens: Vec<TokenTree> = list.tokens.clone().into_iter().collect();
        matches!(tokens.as_slice(), [TokenTree::Ident(ident)] if ident == "test")
    })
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
    let canon_dir = match fs::canonicalize(member_dir) {
        Ok(resolved) => resolved,
        Err(_) => member_dir.to_path_buf(),
    };
    let canon_path = match fs::canonicalize(path) {
        Ok(resolved) => resolved,
        Err(_) => path.to_path_buf(),
    };
    let norm_dir = normalize_cmp_path(&canon_dir);
    let norm_path = normalize_cmp_path(&canon_path);
    let prefix = format!("{}/", norm_dir.trim_end_matches('/'));
    let Some(rel) = norm_path.strip_prefix(&prefix) else {
        return false;
    };
    if rel.starts_with("src/bin/") {
        return false;
    }
    rel == "tests.rs"
        || rel.starts_with("tests/")
        || rel.ends_with("/tests.rs")
        || rel.contains("/tests/")
}

const FORBIDDEN_PATHS: &[&str] = &[
    "std::fs",
    "std::net",
    "std::process",
    "std::env",
    "std::io",
    "std::os",
    "std::time",
    "std::thread",
    "std::path",
    "cap_std",
    "cap_fs_ext",
    "cap_net_ext",
    "std::os::fd",
    "std::os::unix::io",
    "std::os::unix::net",
    "std::os::windows::io",
];

pub(super) const FORBIDDEN_IO_MACROS: &[&str] = &[
    "println",
    "eprintln",
    "print",
    "eprint",
    "dbg",
    "include_str",
    "include_bytes",
];

pub(super) const FORBIDDEN_RENAME_NAMESPACES: &[&str] = &[
    "std",
    "std::os",
    "std::os::unix",
    "std::os::windows",
    "cap_std",
    "cap_fs_ext",
    "cap_net_ext",
    "std_shims",
];

const FORBIDDEN_EXTERN_CRATES: &[&str] = &[
    "std",
    "cap_std",
    "cap_fs_ext",
    "cap_net_ext",
    "tokio",
    "async_std",
    "reqwest",
    "ureq",
    "std_shims",
];

pub(super) fn check_extern_crate_name(
    rel_file: &str,
    crate_name: &str,
    span: Span,
    findings: &mut Vec<Finding>,
) {
    if !FORBIDDEN_EXTERN_CRATES.contains(&crate_name) {
        return;
    }
    findings.push(pure_core_span_error(
        rel_file,
        span,
        format!("forbidden `extern crate {crate_name}` in pure-core crate"),
        "remove `extern crate` references to `std` or capability/I/O crates from pure-core crates",
    ));
}

pub(super) fn emit_pure_core_alias_error(
    rel_file: &str,
    span: Span,
    namespace: &str,
    findings: &mut Vec<Finding>,
) {
    findings.push(pure_core_span_error(
        rel_file,
        span,
        format!("aliasing forbidden I/O namespace `{namespace}` in pure-core crate"),
        "do not alias `std`, `std::os`, or capability crate namespaces inside pure-core crates",
    ));
}

pub(super) fn check_normalized_path(
    rel_file: &str,
    normalized: &str,
    span: Span,
    findings: &mut Vec<Finding>,
) {
    let Some(matched) = matches_forbidden_path(normalized) else {
        return;
    };
    findings.push(pure_core_span_error(
        rel_file,
        span,
        format!("forbidden I/O or capability path `{normalized}` (matches `{matched}`) in pure-core crate"),
        "move all filesystem, network, process, environment, and stdio operations outside pure-core crates",
    ));
}

pub(super) fn matches_forbidden_path(normalized: &str) -> Option<&'static str> {
    FORBIDDEN_PATHS.iter().copied().find(|prefix| {
        normalized == *prefix
            || normalized
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with("::"))
    })
}

fn pure_core_span_error(
    rel_file: &str,
    span: Span,
    message: String,
    fix_hint: &str,
) -> Finding {
    let (line, col) = span_pos(span);
    Finding::error("SR-C-PURE-CORE", message, fix_hint)
        .with_file(rel_file.to_owned())
        .with_span(line, col)
}
