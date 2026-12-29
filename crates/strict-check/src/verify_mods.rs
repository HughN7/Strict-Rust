use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use syn::Item;
use walkdir::WalkDir;

use crate::config::{discover_workspace_members, normalize_rel_path};
use crate::output::Finding;

pub(crate) fn verify_test_modules(root: &Path, findings: &mut Vec<Finding>) {
    let member_src_roots = collect_member_src_roots(root);
    let module_paths = collect_test_module_paths(root, &member_src_roots);
    for rel_path in module_paths {
        inspect_test_file_inner_cfg(root, &rel_path, findings);
        verify_parent_mod_for_tests(root, &rel_path, &member_src_roots, findings);
        let Some(parent_dir) = strip_tests_suffix(&rel_path) else {
            continue;
        };
        let mut cur_dir = parent_dir;
        while !is_crate_src_root(&member_src_roots, cur_dir) {
            let Some((parent, child_mod)) = cur_dir.rsplit_once('/') else {
                break;
            };
            let req = AncestorCheckReq {
                root,
                parent_dir: parent,
                child_mod,
                orig_rel: &rel_path,
                member_src_roots: &member_src_roots,
            };
            verify_single_ancestor_mod(&req, findings);
            cur_dir = parent;
        }
    }
}

fn collect_member_src_roots(root: &Path) -> BTreeSet<String> {
    let mut roots = BTreeSet::new();
    let Ok(members) = discover_workspace_members(root) else {
        return roots;
    };
    for member in members {
        if member == root {
            roots.insert(String::from("src"));
        } else if let Some(rel) = normalize_rel_path(root, &member) {
            roots.insert(format!("{rel}/src"));
        }
        crate::verify_mods_roots::collect_custom_target_dirs(root, &member, &mut roots);
    }
    roots
}

pub(crate) fn glob_matches_prefix(rel: &str, glob: &str, strict_ancestor: bool) -> bool {
    let rel_segs: Vec<&str> = rel.split('/').filter(|seg| !seg.is_empty()).collect();
    let glob_segs: Vec<&str> = glob.split('/').filter(|seg| !seg.is_empty()).collect();
    if strict_ancestor
        && (rel_segs.is_empty()
            || (rel_segs.len() >= glob_segs.len() && !glob_segs.contains(&"**")))
    {
        return false;
    }
    for (idx, r_seg) in rel_segs.iter().enumerate() {
        let Some(g_seg) = glob_segs.get(idx) else {
            return false;
        };
        if *g_seg == "**" {
            return true;
        }
        let Ok(compiled) = globset::GlobBuilder::new(g_seg)
            .case_insensitive(cfg!(any(windows, target_os = "macos")))
            .literal_separator(true)
            .build()
        else {
            return true;
        };
        if !compiled.compile_matcher().is_match(r_seg) {
            return false;
        }
    }
    true
}

fn collect_test_module_paths(root: &Path, src_roots: &BTreeSet<String>) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    for src_rel in src_roots {
        let dir = root.join(src_rel);
        if dir.is_dir() {
            collect_dir_test_modules(root, &dir, src_roots, &mut paths);
        }
    }
    paths
}

fn collect_dir_test_modules(
    root: &Path,
    src_dir: &Path,
    src_roots: &BTreeSet<String>,
    paths: &mut BTreeSet<String>,
) {
    for entry_res in WalkDir::new(src_dir).follow_links(false) {
        let Ok(entry) = entry_res else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(rel_path) = normalize_rel_path(root, entry.path()) else {
            continue;
        };
        if is_test_module_under_roots(&rel_path, src_roots) {
            paths.insert(rel_path);
        }
    }
}

fn is_test_module_under_roots(rel_path: &str, src_roots: &BTreeSet<String>) -> bool {
    let cmp = if cfg!(any(windows, target_os = "macos")) {
        rel_path.to_ascii_lowercase()
    } else {
        rel_path.to_owned()
    };
    if !cmp.ends_with("/tests.rs") && !cmp.ends_with("/tests/mod.rs") {
        return false;
    }
    src_roots.iter().any(|root_rel| {
        let prefix = if cfg!(any(windows, target_os = "macos")) {
            format!("{}/", root_rel.to_ascii_lowercase())
        } else {
            format!("{root_rel}/")
        };
        cmp.starts_with(&prefix)
    })
}

fn inspect_test_file_inner_cfg(root: &Path, rel_path: &str, findings: &mut Vec<Finding>) {
    let Ok(src) = fs::read_to_string(root.join(rel_path)) else {
        return;
    };
    let Ok(parsed) = syn::parse_file(&src) else {
        return;
    };
    if has_inner_cfg_attr(&parsed.attrs) {
        findings.push(
            Finding::error(
                "SR-T-NAMES",
                format!("inner `#![cfg]` / `#![cfg_attr]` in `{rel_path}` can disable protected tests"),
                "remove inner `#![cfg]` / `#![cfg_attr]` attributes from test module files",
            )
            .with_file(rel_path),
        );
    }
}

fn verify_parent_mod_for_tests(
    root: &Path,
    rel_path: &str,
    member_src_roots: &BTreeSet<String>,
    findings: &mut Vec<Finding>,
) {
    let Some(parent_dir) = strip_tests_suffix(rel_path) else {
        return;
    };
    let candidate_rels = resolve_parent_candidates(root, parent_dir, member_src_roots);
    let existing: Vec<String> = candidate_rels
        .into_iter()
        .filter(|rel| root.join(rel).is_file())
        .collect();
    if existing.is_empty() {
        findings.push(Finding::error("SR-T-NAMES", format!("test module `{rel_path}` has no parent module file in `{parent_dir}`"), "declare `#[cfg(test)] mod tests;` in the parent module or remove the disconnected tests file").with_file(rel_path));
        return;
    }

    let mut found_external = false;
    for parent_rel in &existing {
        let req = ModInspectReq {
            root,
            parent_rel,
            target_mod: "tests",
            require_cfg_test: true,
            allow_exact_cfg_test: true,
        };
        let (ext, inline) = inspect_named_mod_in_file(&req, findings);
        if ext {
            found_external = true;
        }
        if inline {
            findings.push(Finding::error("SR-T-NAMES", format!("parent module `{parent_rel}` defines an inline, redirected, or macro-generated `mod tests` block instead of plain `#[cfg(test)] mod tests;` for `{rel_path}`"), "replace it with plain `#[cfg(test)] mod tests;`").with_file(parent_rel));
        }
    }
    if !found_external {
        findings.push(Finding::error("SR-T-NAMES", format!("test module `{rel_path}` is disconnected (missing plain `#[cfg(test)] mod tests;` declaration)"), "restore `#[cfg(test)] mod tests;` in the parent module").with_file(rel_path));
    }
}

fn strip_tests_suffix(rel_path: &str) -> Option<&str> {
    let cmp = if cfg!(any(windows, target_os = "macos")) {
        rel_path.to_ascii_lowercase()
    } else {
        rel_path.to_owned()
    };
    if cmp.ends_with("/tests/mod.rs") {
        rel_path.get(..rel_path.len().saturating_sub("/tests/mod.rs".len()))
    } else if cmp.ends_with("/tests.rs") {
        rel_path.get(..rel_path.len().saturating_sub("/tests.rs".len()))
    } else {
        None
    }
}

struct AncestorCheckReq<'a> {
    root: &'a Path,
    parent_dir: &'a str,
    child_mod: &'a str,
    orig_rel: &'a str,
    member_src_roots: &'a BTreeSet<String>,
}

fn verify_single_ancestor_mod(req: &AncestorCheckReq<'_>, findings: &mut Vec<Finding>) {
    let candidates = resolve_parent_candidates(req.root, req.parent_dir, req.member_src_roots);
    let existing: Vec<String> = candidates
        .into_iter()
        .filter(|rel| req.root.join(rel).is_file())
        .collect();
    if existing.is_empty() {
        findings.push(Finding::error("SR-T-NAMES", format!("ancestor module for `{}` is missing in `{}`", req.orig_rel, req.parent_dir), "restore the ancestor module declaration leading to the test module").with_file(req.orig_rel));
        return;
    }
    let allow_exact_cfg_test = eq_fs_path(req.child_mod, "tests");
    let mut found_external = false;
    for parent_rel in &existing {
        let inspect_req = ModInspectReq {
            root: req.root,
            parent_rel,
            target_mod: req.child_mod,
            require_cfg_test: false,
            allow_exact_cfg_test,
        };
        let (ext, bad) = inspect_named_mod_in_file(&inspect_req, findings);
        found_external |= ext;
        if bad {
            findings.push(Finding::error("SR-T-NAMES", format!("ancestor module `{parent_rel}` uses an inline, redirected, or macro-generated `mod {}` disconnecting `{}`", req.child_mod, req.orig_rel), format!("replace it with plain `mod {};`", req.child_mod)).with_file(parent_rel));
        }
    }
    if !found_external {
        findings.push(Finding::error("SR-T-NAMES", format!("test module `{}` is disconnected: missing plain `mod {};` in `{}`", req.orig_rel, req.child_mod, req.parent_dir), format!("restore `mod {};` in the ancestor module", req.child_mod)).with_file(req.orig_rel));
    }
}

struct ManifestEntryReq<'a> {
    root: &'a Path,
    member_dir: &'a Path,
    parent_dir: &'a str,
    manifest: &'a toml::Value,
}

fn resolve_parent_candidates(
    root: &Path,
    parent_dir: &str,
    member_src_roots: &BTreeSet<String>,
) -> Vec<String> {
    if !is_crate_src_root(member_src_roots, parent_dir) {
        let mut cands = vec![format!("{parent_dir}/mod.rs"), format!("{parent_dir}.rs")];
        if parent_dir.contains("/src/bin/") || parent_dir.starts_with("src/bin/") {
            cands.push(format!("{parent_dir}/main.rs"));
        }
        return cands;
    }
    let member_dir = if eq_fs_path(parent_dir, "src") {
        root.to_path_buf()
    } else if parent_dir.len() >= 4
        && eq_fs_path(
            parent_dir
                .get(parent_dir.len().saturating_sub(4)..)
                .unwrap_or(""),
            "/src",
        )
    {
        let prefix = parent_dir
            .get(..parent_dir.len().saturating_sub(4))
            .unwrap_or("");
        root.join(prefix)
    } else {
        root.join(parent_dir).parent().map_or_else(|| root.to_path_buf(), Path::to_path_buf)
    };
    let mut cands = Vec::new();
    if let Ok(content) = fs::read_to_string(member_dir.join("Cargo.toml"))
        && let Ok(manifest) = toml::from_str::<toml::Value>(&content)
    {
        let req = ManifestEntryReq {
            root,
            member_dir: &member_dir,
            parent_dir,
            manifest: &manifest,
        };
        collect_manifest_entry_candidates(&req, &mut cands);
    }
    if cands.is_empty() {
        let lib_rel = format!("{parent_dir}/lib.rs");
        if root.join(&lib_rel).is_file() {
            cands.push(lib_rel);
        } else {
            cands.push(format!("{parent_dir}/main.rs"));
        }
    }
    cands
}

fn collect_manifest_entry_candidates(req: &ManifestEntryReq<'_>, out: &mut Vec<String>) {
    if let Some(lib_path) = req
        .manifest
        .get("lib")
        .and_then(|lib| lib.get("path"))
        .and_then(toml::Value::as_str)
    {
        push_member_rel(req.root, req.member_dir, lib_path, out);
        return;
    }
    let lib_rel = format!("{}/lib.rs", req.parent_dir);
    if req.root.join(&lib_rel).is_file() {
        out.push(lib_rel);
        return;
    }
    if let Some(bins) = req.manifest.get("bin").and_then(toml::Value::as_array) {
        let bin_paths: Vec<&str> = bins
            .iter()
            .filter_map(|bin| bin.get("path").and_then(toml::Value::as_str))
            .collect();
        for bin_path in bin_paths {
            push_member_rel(req.root, req.member_dir, bin_path, out);
        }
    }
    let autobins = req
        .manifest
        .get("package")
        .and_then(|pkg| pkg.get("autobins"))
        .and_then(toml::Value::as_bool)
        .unwrap_or(true);
    if autobins && req.root.join(format!("{}/main.rs", req.parent_dir)).is_file() {
        let main_rel = format!("{}/main.rs", req.parent_dir);
        if !out.contains(&main_rel) {
            out.push(main_rel);
        }
    }
}

fn push_member_rel(root: &Path, member_dir: &Path, rel_in_member: &str, out: &mut Vec<String>) {
    let joined = member_dir.join(rel_in_member.trim_start_matches("./"));
    if let Some(rel) = normalize_rel_path(root, &joined)
        && !out.contains(&rel)
    {
        out.push(rel);
    }
}

struct ModInspectReq<'a> {
    root: &'a Path,
    parent_rel: &'a str,
    target_mod: &'a str,
    require_cfg_test: bool,
    allow_exact_cfg_test: bool,
}

fn inspect_named_mod_in_file(
    req: &ModInspectReq<'_>,
    findings: &mut Vec<Finding>,
) -> (bool, bool) {
    let Ok(src) = fs::read_to_string(req.root.join(req.parent_rel)) else {
        findings.push(Finding::error("SR-T-NAMES", format!("failed to read parent module `{}`", req.parent_rel), "ensure the parent module file is readable").with_file(req.parent_rel));
        return (false, false);
    };
    let Ok(parsed) = syn::parse_file(&src) else {
        findings.push(Finding::error("SR-T-NAMES", format!("failed to parse parent module `{}` while checking `mod {};`", req.parent_rel, req.target_mod), "fix Rust syntax errors in the parent module").with_file(req.parent_rel));
        return (false, false);
    };

    if has_inner_cfg_attr(&parsed.attrs) {
        findings.push(Finding::error("SR-T-NAMES", format!("inner `#![cfg]` / `#![cfg_attr]` on `{}` can disable protected test modules", req.parent_rel), "remove inner `#![cfg]` / `#![cfg_attr]` attributes from crate roots and test ancestor modules").with_file(req.parent_rel));
    }

    let mut has_external = false;
    let mut has_inline = false;
    for item in &parsed.items {
        if let Item::Macro(item_macro) = item {
            has_inline |= macro_declares_mod(&item_macro.mac.tokens, req.target_mod);
            continue;
        }
        let Item::Mod(item_mod) = item else {
            continue;
        };
        if strip_raw_ident(&item_mod.ident) != req.target_mod {
            continue;
        }
        let attrs_ok = if req.require_cfg_test {
            has_only_exact_cfg_test(&item_mod.attrs)
        } else if req.allow_exact_cfg_test && has_only_exact_cfg_test(&item_mod.attrs) {
            true
        } else {
            !has_path_or_cfg_attr(&item_mod.attrs)
        };
        if item_mod.content.is_none() && attrs_ok {
            has_external = true;
        } else {
            has_inline = true;
        }
    }
    (has_external, has_inline)
}

fn has_inner_cfg_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !matches!(attr.style, syn::AttrStyle::Inner(_)) {
            return false;
        }
        let Some(seg) = attr.path().segments.last() else {
            return false;
        };
        let name = strip_raw_ident(&seg.ident);
        name == "cfg" || name == "cfg_attr"
    })
}

fn has_path_or_cfg_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let Some(seg) = attr.path().segments.last() else {
            return false;
        };
        let name = strip_raw_ident(&seg.ident);
        matches!(name.as_str(), "path" | "cfg" | "cfg_attr")
    })
}

fn macro_declares_mod(root_tokens: &TokenStream, target_mod: &str) -> bool {
    let mut stack = vec![root_tokens.clone()];
    let mut trees: Vec<TokenTree> = Vec::new();
    let mut idx: usize = 0;
    loop {
        let Some(tree) = trees.get(idx) else {
            let Some(next_stream) = stack.pop() else {
                return false;
            };
            trees = next_stream.into_iter().collect();
            idx = 0;
            continue;
        };
        if let TokenTree::Group(group) = tree {
            stack.push(group.stream());
            idx = idx.saturating_add(1);
            continue;
        }
        if let TokenTree::Ident(ident) = tree
            && strip_raw_ident(ident) == "mod"
            && matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Ident(name)) if strip_raw_ident(name) == target_mod)
        {
            return true;
        }
        idx = idx.saturating_add(1);
    }
}

fn has_only_exact_cfg_test(attrs: &[syn::Attribute]) -> bool {
    let non_doc: Vec<&syn::Attribute> = attrs
        .iter()
        .filter(|attr| {
            attr.path()
                .segments
                .last()
                .is_none_or(|seg| strip_raw_ident(&seg.ident) != "doc")
        })
        .collect();
    if non_doc.len() != 1 {
        return false;
    }
    let Some(attr) = non_doc.first() else {
        return false;
    };
    let syn::Meta::List(list) = &attr.meta else {
        return false;
    };
    let Some(seg) = list.path.segments.last() else {
        return false;
    };
    if list.path.segments.len() != 1 || strip_raw_ident(&seg.ident) != "cfg" {
        return false;
    }
    syn::parse2::<syn::Ident>(list.tokens.clone())
        .is_ok_and(|pred| strip_raw_ident(&pred) == "test")
}

fn strip_raw_ident(ident: &proc_macro2::Ident) -> String {
    let raw = ident.to_string();
    raw.strip_prefix("r#").unwrap_or(&raw).to_owned()
}

fn is_crate_src_root(member_src_roots: &BTreeSet<String>, cur_dir: &str) -> bool {
    if member_src_roots.is_empty() {
        return eq_fs_path(cur_dir, "src");
    }
    member_src_roots.iter().any(|root| eq_fs_path(root, cur_dir))
}

fn eq_fs_path(left: &str, right: &str) -> bool {
    if cfg!(any(windows, target_os = "macos")) {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_redirected_and_macro_generated_tests_mod() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/app/src")).expect("mkdir");
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n").expect("root cargo");
        fs::write(root.join("crates/app/Cargo.toml"), "[package]\nname = \"app\"\nversion = \"0.1.0\"\n").expect("app cargo");
        fs::write(root.join("crates/app/src/tests.rs"), "#[test]\nfn real_test() {}\n").expect("tests.rs");
        fs::write(root.join("crates/app/src/lib.rs"), "#[cfg_attr(all(), path = \"fake.rs\")]\nmod tests;\nmacro_rules! mk { () => { mod tests {} }; }\nmk!();\n").expect("lib.rs");

        let mut findings = Vec::new();
        verify_test_modules(root, &mut findings);
        assert!(findings.iter().any(|finding| finding.rule == "SR-T-NAMES"));
    }

    #[test]
    fn r2_s4_01_nested_test_mod_ancestor_detachment_caught() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/app/src/sub")).expect("mkdir");
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n").expect("root");
        fs::write(root.join("crates/app/Cargo.toml"), "[package]\nname = \"app\"\nversion = \"0.1.0\"\n").expect("app");
        fs::write(root.join("crates/app/src/lib.rs"), "#[cfg(test)]\nmod sub { pub mod tests {} }\n").expect("lib");
        fs::write(root.join("crates/app/src/sub/mod.rs"), "#[cfg(test)]\nmod tests;\n").expect("sub");
        fs::write(root.join("crates/app/src/sub/tests.rs"), "#[test]\nfn sr_001() {}\n").expect("tests");
        let mut findings = Vec::new();
        verify_test_modules(root, &mut findings);
        assert!(findings.iter().any(|finding| finding.rule == "SR-T-NAMES"));
    }

    #[test]
    fn r3_s4_01_04_05_glob_prefix_and_src_named_submod() {
        assert!(glob_matches_prefix("crates", "crates/*", true));
        assert!(glob_matches_prefix("crates/app/src/a/b", "crates/*/src/**/tests.rs", false));
        assert!(glob_matches_prefix("crates/app/src/a/b/c", "crates/*/src/**/tests/**", false));
        assert!(!glob_matches_prefix("crates/app/src/lib.rs", "crates/*/tests/**", false));
        assert!(glob_matches_prefix("crates/app1", "crates/app?/tests/**", false));
        assert!(glob_matches_prefix("crates", "{crates,spec}/**/tests/**", false));
        #[cfg(any(windows, target_os = "macos"))]
        assert!(glob_matches_prefix("Crates", "crates/*/tests/**", false));

        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/app/src/src")).expect("mkdir");
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n").expect("root");
        fs::write(root.join("crates/app/Cargo.toml"), "[package]\nname = \"app\"\nversion = \"0.1.0\"\n").expect("app");
        fs::write(root.join("crates/app/src/Cargo.toml"), "").expect("decoy cargo");
        fs::write(root.join("crates/app/src/lib.rs"), "#[cfg(test)]\nmod src { pub mod tests { #[test] fn sr_001() {} } }\n").expect("lib");
        fs::write(root.join("crates/app/src/src/tests.rs"), "#[test]\nfn sr_001() {}\n").expect("tests");
        let mut findings = Vec::new();
        verify_test_modules(root, &mut findings);
        assert!(findings.iter().any(|finding| finding.rule == "SR-T-NAMES"));
    }

    #[test]
    fn allows_tests_sub_tests_under_cfg_test_mod_tests() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/app/src/tests/sub")).expect("mkdir");
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n").expect("root");
        fs::write(root.join("crates/app/Cargo.toml"), "[package]\nname = \"app\"\nversion = \"0.1.0\"\n").expect("app");
        fs::write(root.join("crates/app/src/lib.rs"), "#[cfg(test)]\nmod tests;\n").expect("lib");
        fs::write(root.join("crates/app/src/tests/mod.rs"), "mod sub;\n").expect("tests mod");
        fs::write(root.join("crates/app/src/tests/sub.rs"), "#[cfg(test)]\nmod tests;\n").expect("sub");
        fs::write(root.join("crates/app/src/tests/sub/tests.rs"), "#[test]\nfn sr_001_sub() {}\n").expect("sub tests");
        let mut findings = Vec::new();
        verify_test_modules(root, &mut findings);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }
}
