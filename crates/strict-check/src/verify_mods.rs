use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use syn::Item;

use crate::config::{LockFile, discover_workspace_members, normalize_rel_path};
use crate::output::Finding;

pub(crate) fn verify_locked_test_modules(
    root: &Path,
    lock_doc: &LockFile,
    findings: &mut Vec<Finding>,
) {
    let member_src_roots = collect_member_src_roots(root);
    let module_paths = collect_test_module_paths(root, lock_doc);
    for rel_path in module_paths {
        verify_parent_mod_for_tests(root, &rel_path, findings);
        let Some(parent_dir) = rel_path
            .strip_suffix("/tests/mod.rs")
            .or_else(|| rel_path.strip_suffix("/tests.rs"))
        else {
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
    }
    roots
}

fn is_crate_src_root(member_src_roots: &BTreeSet<String>, cur_dir: &str) -> bool {
    if member_src_roots.is_empty() {
        return cur_dir == "src";
    }
    member_src_roots.contains(cur_dir)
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

fn collect_test_module_paths(root: &Path, lock_doc: &LockFile) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    for rel_path in lock_doc.files.keys() {
        let is_src_test_mod = (rel_path.starts_with("src/") || rel_path.contains("/src/"))
            && (rel_path.ends_with("/tests.rs")
                || rel_path.ends_with("/tests/mod.rs")
                || rel_path == "src/tests.rs"
                || rel_path == "src/tests/mod.rs");
        if is_src_test_mod {
            paths.insert(rel_path.clone());
        }
    }
    let Ok(members) = discover_workspace_members(root) else {
        return paths;
    };
    let candidates = members.iter().flat_map(|member| {
        [
            member.join("src").join("tests.rs"),
            member.join("src").join("tests").join("mod.rs"),
        ]
    });
    for candidate in candidates.filter(|path| path.is_file()) {
        if let Some(rel) = normalize_rel_path(root, &candidate) {
            paths.insert(rel);
        }
    }
    paths
}

fn verify_parent_mod_for_tests(root: &Path, rel_path: &str, findings: &mut Vec<Finding>) {
    let Some(parent_dir) = rel_path
        .strip_suffix("/tests/mod.rs")
        .or_else(|| rel_path.strip_suffix("/tests.rs"))
    else {
        return;
    };

    let candidate_rels: Vec<String> = if parent_dir.ends_with("/src") || parent_dir == "src" {
        vec![format!("{parent_dir}/lib.rs"), format!("{parent_dir}/main.rs")]
    } else {
        vec![format!("{parent_dir}/mod.rs"), format!("{parent_dir}.rs")]
    };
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
        findings.push(Finding::error("SR-T-NAMES", format!("locked test module `{rel_path}` is disconnected (missing plain `#[cfg(test)] mod tests;` declaration)"), "restore `#[cfg(test)] mod tests;` in the parent module").with_file(rel_path));
    }
}

struct AncestorCheckReq<'a> {
    root: &'a Path,
    parent_dir: &'a str,
    child_mod: &'a str,
    orig_rel: &'a str,
}

fn verify_single_ancestor_mod(req: &AncestorCheckReq<'_>, findings: &mut Vec<Finding>) {
    let candidates: Vec<String> = if req.parent_dir.ends_with("/src") || req.parent_dir == "src" {
        vec![format!("{}/lib.rs", req.parent_dir), format!("{}/main.rs", req.parent_dir)]
    } else {
        vec![format!("{}/mod.rs", req.parent_dir), format!("{}.rs", req.parent_dir)]
    };
    let existing: Vec<String> = candidates
        .into_iter()
        .filter(|rel| req.root.join(rel).is_file())
        .collect();
    if existing.is_empty() {
        findings.push(Finding::error("SR-T-NAMES", format!("ancestor module for `{}` is missing in `{}`", req.orig_rel, req.parent_dir), "restore the ancestor module declaration leading to the locked tests").with_file(req.orig_rel));
        return;
    }
    let mut found_external = false;
    for parent_rel in &existing {
        let inspect_req = ModInspectReq {
            root: req.root,
            parent_rel,
            target_mod: req.child_mod,
            require_cfg_test: false,
        };
        let (ext, bad) = inspect_named_mod_in_file(&inspect_req, findings);
        found_external |= ext;
        if bad {
            findings.push(Finding::error("SR-T-NAMES", format!("ancestor module `{parent_rel}` uses an inline, redirected, or macro-generated `mod {}` disconnecting `{}`", req.child_mod, req.orig_rel), format!("replace it with plain `mod {};`", req.child_mod)).with_file(parent_rel));
        }
    }
    if !found_external {
        findings.push(Finding::error("SR-T-NAMES", format!("locked test module `{}` is disconnected: missing plain `mod {};` in `{}`", req.orig_rel, req.child_mod, req.parent_dir), format!("restore `mod {};` in the ancestor module", req.child_mod)).with_file(req.orig_rel));
    }
}

struct ModInspectReq<'a> {
    root: &'a Path,
    parent_rel: &'a str,
    target_mod: &'a str,
    require_cfg_test: bool,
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
        if item_mod.ident != req.target_mod {
            continue;
        }
        let attrs_ok = if req.require_cfg_test {
            has_only_exact_cfg_test(&item_mod.attrs)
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

fn has_path_or_cfg_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let Some(seg) = attr.path().segments.last() else {
            return false;
        };
        matches!(seg.ident.to_string().as_str(), "path" | "cfg" | "cfg_attr")
    })
}

fn macro_declares_mod(root_tokens: &TokenStream, target_mod: &str) -> bool {
    let mut stack = vec![root_tokens.clone()];
    while let Some(stream) = stack.pop() {
        let trees: Vec<TokenTree> = stream.into_iter().collect();
        if trees_declare_mod(&trees, target_mod, &mut stack) {
            return true;
        }
    }
    false
}

fn trees_declare_mod(trees: &[TokenTree], target_mod: &str, stack: &mut Vec<TokenStream>) -> bool {
    for (idx, tree) in trees.iter().enumerate() {
        if let TokenTree::Group(group) = tree {
            stack.push(group.stream());
            continue;
        }
        if let TokenTree::Ident(ident) = tree
            && ident == "mod"
            && matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Ident(name)) if name == target_mod)
        {
            return true;
        }
    }
    false
}

fn has_only_exact_cfg_test(attrs: &[syn::Attribute]) -> bool {
    if attrs.len() != 1 {
        return false;
    }
    let Some(attr) = attrs.first() else {
        return false;
    };
    let syn::Meta::List(list) = &attr.meta else {
        return false;
    };
    if !list.path.is_ident("cfg") {
        return false;
    }
    syn::parse2::<syn::Ident>(list.tokens.clone()).is_ok_and(|pred| pred == "test")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn rejects_redirected_and_macro_generated_tests_mod() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/app/src")).expect("mkdir");
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .expect("root cargo");
        fs::write(
            root.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
        )
        .expect("app cargo");
        fs::write(
            root.join("crates/app/src/tests.rs"),
            "#[test]\nfn real_test() {}\n",
        )
        .expect("tests.rs");
        fs::write(
            root.join("crates/app/src/lib.rs"),
            "#[cfg_attr(all(), path = \"fake.rs\")]\nmod tests;\nmacro_rules! mk { () => { mod tests {} }; }\nmk!();\n",
        )
        .expect("lib.rs");

        let mut files = BTreeMap::new();
        files.insert(String::from("crates/app/src/tests.rs"), String::from("00"));
        let lock_doc = LockFile {
            schema: 1,
            strict_check_version: String::from("0.1.0"),
            locked_at: String::from("2026-12-25"),
            review: String::from("review/2026-12-25-001.json"),
            files,
            tests: crate::config::LockedTests::default(),
            scenarios: crate::config::LockedScenarios::default(),
        };
        let mut findings = Vec::new();
        verify_locked_test_modules(root, &lock_doc, &mut findings);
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
        let mut files = BTreeMap::new();
        files.insert(String::from("crates/app/src/sub/tests.rs"), String::from("00"));
        let lock_doc = LockFile {
            schema: 1,
            strict_check_version: String::from("0.1.0"),
            locked_at: String::from("2026-12-25"),
            review: String::from("review/2026-12-25-001.json"),
            files,
            tests: crate::config::LockedTests::default(),
            scenarios: crate::config::LockedScenarios::default(),
        };
        let mut findings = Vec::new();
        verify_locked_test_modules(root, &lock_doc, &mut findings);
        assert!(findings.iter().any(|finding| finding.rule == "SR-T-NAMES"));
    }

    #[test]
    fn r3_s4_01_04_05_glob_prefix_and_src_named_submod() {
        assert!(glob_matches_prefix("crates", "crates/*", true));
        assert!(glob_matches_prefix("crates/app/src/a/b", "crates/*/src/**/tests.rs", false));
        assert!(glob_matches_prefix("crates/app/src/a/b/c", "crates/*/src/**/tests/**", false));
        assert!(!glob_matches_prefix("crates/app/src/lib.rs", "crates/*/tests/**", false));
        // R4-S4-03: ?, [...], {...} glob syntax (and case folding on Windows/macOS)
        assert!(glob_matches_prefix("crates/app1", "crates/app?/tests/**", false));
        assert!(glob_matches_prefix("crates", "{crates,spec}/**/tests/**", false));
        #[cfg(any(windows, target_os = "macos"))]
        assert!(glob_matches_prefix("Crates", "crates/*/tests/**", false));

        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/app/src/src")).expect("mkdir");
        fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n").expect("root");
        fs::write(root.join("crates/app/Cargo.toml"), "[package]\nname = \"app\"\nversion = \"0.1.0\"\n").expect("app");
        // R4-S4-02: decoy Cargo.toml inside src/ must NOT stop ancestor verification
        fs::write(root.join("crates/app/src/Cargo.toml"), "").expect("decoy cargo");
        fs::write(
            root.join("crates/app/src/lib.rs"),
            "#[cfg(test)]\nmod src { pub mod tests { #[test] fn sr_001() {} } }\n",
        )
        .expect("lib");
        fs::write(root.join("crates/app/src/src/tests.rs"), "#[test]\nfn sr_001() {}\n").expect("tests");
        let mut files = BTreeMap::new();
        files.insert(String::from("crates/app/src/src/tests.rs"), String::from("00"));
        let lock_doc = LockFile {
            schema: 1,
            strict_check_version: String::from("0.1.0"),
            locked_at: String::from("2026-12-25"),
            review: String::from("review/2026-12-25-001.json"),
            files,
            tests: crate::config::LockedTests::default(),
            scenarios: crate::config::LockedScenarios::default(),
        };
        let mut findings = Vec::new();
        verify_locked_test_modules(root, &lock_doc, &mut findings);
        assert!(findings.iter().any(|finding| finding.rule == "SR-T-NAMES"));
    }
}
